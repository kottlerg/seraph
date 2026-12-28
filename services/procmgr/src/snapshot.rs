// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/snapshot.rs

//! `SNAPSHOT` and `CHECKPOINT`: capture a live process's pages into a memory
//! object charged to the snapshotter (services/procmgr/docs/ipc-interface.md
//! § Label 33: `SNAPSHOT`, § Label 35: `CHECKPOINT`). A checkpoint is the
//! same capture, with the process's consent checked under the hold and a
//! checkpoint section in the layout ([`Consent`]).
//!
//! Every request to memmgr names the target's image object, when procmgr
//! shares one with it (`memmgr_labels::CAPTURE_IMAGE`), so memmgr reports the
//! pages the target attaches of it, and has no copy of, by their image page
//! instead of their bytes. Before the hold, procmgr has memmgr post the
//! target's chunks on disk to the swap service and count the pages of its
//! regions it would write that no mapping shows
//! (`memmgr_labels::CAPTURE_COUNT`), waits a bounded time while the swap
//! service restores them, counts the target's mapped pages, and requests frames
//! for both on the snapshotter's account. It then holds the target's address
//! space (`SYS_ASPACE_HOLD`), so no thread of it runs, registered or not.
//! memmgr describes every region of the target and
//! writes what it holds of each into the frames
//! (`memmgr_labels::CAPTURE_CHUNKS`), from wherever it holds each chunk in that
//! turn, so no eviction meanwhile can move a chunk's content out of the
//! capture; a chunk still on disk it posts to the swap service, and procmgr
//! asks for it again after a pause, waiting a bounded time while the swap
//! service restores it. procmgr copies every listed page outside the regions
//! (`SYS_THREAD_READ_MEM`) into the next frames, then writes the layout into
//! frames of its own grant, the threads' register files read into it one at a
//! time (`SYS_THREAD_READ_REGS`: the main thread's, then each registered
//! one's), and releases the space. Last it seals the layout and the data, in
//! that order, into one memory object on the account.
//!
//! What a capture costs procmgr is bounded, whatever the target and the
//! account do (docs/supervision.md § Fatal Services, rule 3): the layout's
//! regions and runs in its heap, joined as they are found, at most
//! `ipc::procmgr_snapshot::ENTRIES_MAX`; one thread's register file; the
//! handles of the target's registered threads; [`COPY_PAGES`] pages of
//! buffer; and a capability for each grant, at most one seal's. Everything else
//! is written into the snapshotter's frames as it is produced, through the
//! kernel (`SYS_MEMORY_WRITE`): procmgr maps none of them, and holds no
//! reference to memory the account's server may still write.
//!
//! The account is a memmgr SEND the snapshotter presents, which the request
//! carries: procmgr cannot tell that it names memmgr, so every call on it
//! is bounded ([`ACCOUNT_CALL_TIMEOUT_MS`]), and so is the time they take in
//! all ([`ACCOUNT_WAIT_MS`]), and the first failure fails the
//! capture, releasing the hold and every grant taken. Under the hold procmgr
//! calls only memmgr, on its own endpoint and on the account, waits on the
//! swap service at most [`CAPTURE_STALL_PAUSES`] pauses in a row that restore
//! nothing and [`CAPTURE_SWAP_WAIT_MS`] in all, and writes no log line, so a
//! held target that serves procmgr (logd among them) or the swap service
//! cannot stall the capture.
//!
//! `OUT_OF_MEMORY` is the reply of every failure that is not the target's
//! end, a held space, a budget's max, a layout past its most entries or a
//! refused checkpoint mark: memmgr's refusal, a memmgr reply that broke the
//! protocol, a grant count past one seal, procmgr's own heap. Each such failure carries the
//! step that failed and what memmgr or the kernel answered there
//! ([`Failure`]), and [`capture`] logs it once the hold and every grant
//! are released.

use crate::arch::current::REGS_SIZE;
use crate::process::CapGuard;
use ipc::memmgr_capture::{
    DESCRIPTOR_WORDS, DESCRIPTORS_MAX, Descriptor, REPLY_WORDS, REQUEST_WORDS,
};
use ipc::procmgr_snapshot::{
    CHECKPOINT_BYTES, Checkpoint, Header, IMAGE_HASH_BYTES, Image, SNAPSHOT_CHECKPOINT,
    SNAPSHOT_COMPLETE, SNAPSHOT_IMAGE, ThreadRecord, record_bytes,
};
use ipc::reply::{self, Fault};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors};
use process_table::app_read::WaitBudget;
use process_table::holds::{HoldEvent, Outcome};
use process_table::snapshot::{
    Ask, Builder, CountPass, Layout, LayoutWriter, Outside, Pages, Refusal, Refused, Role,
    SwapWait, Unread, WriteError, copied_pages, one_seal_names, unread_thread,
};
use std::cell::Cell;
use std::time::Duration;
use syscall_abi::{
    MAX_PAGE_RUNS, MAX_THREAD_MEM_COPY, MSG_CAP_SLOTS_MAX, PAGE_RUN_NO_COPY, PAGE_SIZE, PageRun,
    SyscallError,
};

/// How long procmgr waits, at most, on each call it makes on the
/// snapshotter's account (`REQUEST_MEMORY_CAPS`, `RELEASE_MEMORY_CAPS`,
/// `SEAL_OBJECT`, `OBJECT_RELEASE`): 10 s, as for a caller's file cap. The
/// account is a cap the caller presents, so a server behind it that never
/// answers fails the capture, and releases a held target, once the bound
/// passes, instead of holding the request worker and the target for good.
pub const ACCOUNT_CALL_TIMEOUT_MS: u32 = 10_000;

/// How long procmgr waits on the snapshotter's account in all, for one
/// capture: 30 s, as for a sender's file read
/// (`process_table::client_waits::FILE_REQUEST_DEADLINE_MS`). A capture asks
/// for frames until they cover its pages, so a server that grants one page a
/// call just within [`ACCOUNT_CALL_TIMEOUT_MS`] would otherwise hold the
/// request worker, and a held target, for as many calls as there are pages.
/// It counts the time of the calls alone, since the length of the capture's
/// own work is not the account's to answer for.
const ACCOUNT_WAIT_MS: u64 = 30_000;

/// The codes memmgr refuses `SEAL_OBJECT` with.
const SEAL_REFUSALS: [u64; 3] = [
    memmgr_errors::INVALID_ARGUMENT,
    memmgr_errors::UNAUTHORIZED,
    memmgr_errors::QUOTA,
];

/// Pages of procmgr's own memory the copy reads the target's pages into before
/// it writes them to the data frames: 16, 64 KiB, so one `SYS_MEMORY_WRITE`
/// serves as many reads.
const COPY_PAGES: usize = 16;

// `SYS_THREAD_READ_MEM` copies at most `MAX_THREAD_MEM_COPY` bytes a call,
// and the copy reads a page a call.
const _: () = assert!(MAX_THREAD_MEM_COPY as u64 == PAGE_SIZE);

/// Destination caps one `CAPTURE_CHUNKS` request carries at most: all of a
/// message's cap slots but the last, which carries the image's handle.
const DEST_CAPS: usize = MSG_CAP_SLOTS_MAX - 1;

/// Region ids one `RELEASE_MEMORY_CAPS` names: every data word after the count.
const RELEASE_IDS_PER_CALL: usize = syscall_abi::MSG_DATA_WORDS_MAX - 1;

/// Milliseconds procmgr pauses before it asks memmgr again for the target's
/// chunks on disk, whose slot words memmgr posted to the swap service: a
/// tuning value of the order of a swap slot's read and restore.
const CAPTURE_PAUSE_MS: u64 = 10;

/// Pauses in a row that restore no chunk on disk after which procmgr waits
/// no longer for the swap service, the chunks still on disk then absent: 100,
/// a second of [`CAPTURE_PAUSE_MS`]. It bounds how long a swap service that
/// does not answer, or is the held target or waits on it, holds a capture,
/// before the hold and under it.
const CAPTURE_STALL_PAUSES: u32 = 100;

/// How long one capture waits for the swap service in all, before the hold
/// and under it: 30 s, as [`ACCOUNT_WAIT_MS`]. A service that restores one
/// chunk just inside each [`CAPTURE_STALL_PAUSES`] would otherwise hold the
/// request worker, and a held target, for as many times that as the target has
/// chunks on disk. The chunks still on disk then are absent.
const CAPTURE_SWAP_WAIT_MS: u64 = 30_000;

/// Pauses of [`CAPTURE_PAUSE_MS`] one capture spends in all on registered
/// threads that run while the target's space is held
/// (`process_table::snapshot::Unread::Running`): 10, a tenth of a second. A
/// thread of the target on its way to a declined fault's end reaches it within
/// them unless its CPU is kept from it; one of another address space runs on
/// and is left out.
const THREAD_SETTLE_PAUSES: u32 = 10;

/// What a capture needs of procmgr.
pub struct Context<'a>
{
    /// procmgr's tables, whose entry of the target keeps the holds a capture
    /// shares with a stop and a dump (`job_control::transition`).
    pub tables: &'a crate::process::Tables,
    /// procmgr's SEND on memmgr, for `CAPTURE_CHUNKS`.
    pub memmgr_ep: u64,
    /// The calling worker's IPC buffer.
    pub ipc_buf: *mut u64,
}

/// The target of a capture, taken under the table lock: the caps of its space
/// and its main thread derived, so a teardown meanwhile leaves caps that name
/// the same objects, or that the kernel refuses, and the handles of its
/// registered threads ([`TargetThread::cap`]).
pub struct Target
{
    /// The target's process badge, whose entry keeps its holds.
    pub badge: u64,
    /// The target's `AddressSpace`, with the Hold right the hold takes.
    pub aspace: CapGuard,
    /// The target's main thread, through which its space is listed and read,
    /// and whose state is recorded at index 0.
    pub thread: CapGuard,
    /// The target's registered threads, each with its index in the
    /// `ATTACH_PROCESS` list, ascending.
    pub registered: Vec<TargetThread>,
    /// The target's memmgr badge, which names it to `CAPTURE_CHUNKS`.
    pub memmgr_badge: u64,
    /// The target's image load bias, as `ATTACH_PROCESS` reports it.
    pub load_bias: u64,
    /// The image the target attaches, when procmgr shares one with it.
    pub image: Option<TargetImage>,
}

/// A thread of the target, whose state a capture records.
#[derive(Clone, Copy)]
pub struct TargetThread
{
    /// The thread's index in the `ATTACH_PROCESS` list: 0 for the main
    /// thread, 1 for the first registered one.
    pub index: u64,
    /// For a registered thread, the handle its registry keeps: a capture takes no
    /// slot of procmgr's `CSpace` for it. When the registry
    /// deletes it meanwhile, the kernel refuses the handle, whatever cap took
    /// the slot since (docs/capability-model.md), and the thread is one that
    /// exited.
    pub cap: u64,
}

/// The image a target attaches (services/procmgr/README.md § Image
/// Sharing): a copy of its object's handle, taken under the image cache's
/// lock, and the body it is the image of, which the layout's header names.
pub struct TargetImage
{
    /// A SEND copy of the object's handle.
    pub handle: CapGuard,
    /// The body's SHA-512 and length.
    pub image: Image,
}

/// What a `CHECKPOINT` adds to a capture (docs/checkpoint-restore.md
/// § Checkpoint).
pub struct Consent<'a>
{
    /// Called under the hold: a copy of the Notification of the quiesce point
    /// the request found, while the process is still at it; `NOT_QUIESCED`
    /// when it left it, `INVALID_BADGE` when it ended, `OUT_OF_MEMORY` when
    /// the copy cannot be had.
    pub check: &'a mut dyn FnMut() -> Result<CapGuard, u64>,
    /// The checkpoint section from the process's entry; the capture reads
    /// the words its `ProcessInfo` names under the hold.
    pub section: Checkpoint,
}

/// A capture's object: its handle, its pages, and whether no run is absent.
pub struct Captured
{
    /// The object handle, in procmgr's `CSpace`.
    pub handle: u64,
    /// The object's pages.
    pub pages: u64,
    /// No run of the layout is absent.
    pub complete: bool,
    /// For a checkpoint, the copy of the quiesce point's Notification
    /// ([`Consent::check`]); none for a `SNAPSHOT`.
    pub notify: CapGuard,
    /// What is left of the time the capture may wait on the account's server,
    /// for the release of an object its reply does not deliver
    /// ([`release_object`]).
    pub budget: WaitBudget,
}

/// Capture `target` into a memory object sealed on `account`, a memmgr
/// SEND the snapshotter presents, which stays the caller's. With `consent`
/// the capture is a checkpoint: right after the hold is taken it calls
/// [`Consent::check`] and reads the target's `ProcessInfo`, the layout
/// carries the checkpoint section, and a complete capture's object is
/// marked as a checkpoint ([`mark_checkpoint`]), released when memmgr
/// refuses the mark.
///
/// # Errors
/// [`Consent::check`]'s code; `NOT_RESTORABLE` when memmgr refused a complete
/// checkpoint's mark; `SPACE_HELD` when another capture of the target holds its
/// space, or a hold procmgr did not take does (docs/process-lifecycle.md §
/// Stop, Capture and Dump Holds); `INVALID_BADGE` when the target ended before
/// or during the capture; `LIMIT` when the max of the account's budget node or
/// of an ancestor refused its frames ([`Grants::cover`]), or the target's
/// layout would have more than `ipc::procmgr_snapshot::ENTRIES_MAX` regions and
/// runs; `OUT_OF_MEMORY` when
/// the account refused otherwise or failed a call, granted a run procmgr
/// refuses, or the object would take more grants than one seal names, when
/// memmgr failed a request, or when procmgr's heap refused the capture's own
/// memory. An `OUT_OF_MEMORY` failure is logged
/// ([`Failure::log`]) after the hold and the grants are released.
pub fn capture(
    ctx: &Context,
    target: &Target,
    account: u64,
    consent: Option<&mut Consent<'_>>,
) -> Result<Captured, u64>
{
    take(ctx, target, account, consent).map_err(Failure::reported)
}

/// [`capture`], its failure carrying its step. Every guard it takes (the
/// hold, the grants) is dropped by the time it returns.
fn take(
    ctx: &Context,
    target: &Target,
    account: u64,
    consent: Option<&mut Consent<'_>>,
) -> Result<Captured, Failure>
{
    let account = Account {
        cap: account,
        ipc_buf: ctx.ipc_buf,
        budget: Cell::new(WaitBudget::new(ACCOUNT_WAIT_MS)),
    };
    let top = syscall::user_va_top().map_err(|e| Failure::failed("va-top", e))?;
    // Before the hold: the chunks on disk asked for and waited on, and the
    // frames for what is mapped and what memmgr holds evicted then. Each
    // chunk is read under the hold, wherever memmgr holds it then.
    let mut swap = SwapWait::new(CAPTURE_SWAP_WAIT_MS, CAPTURE_STALL_PAUSES);
    let (unmapped, on_disk) = survey(ctx, target, top, &mut swap)?;
    let mut listing = Listing::new(target.thread.cap(), top)?;
    let mut mapped = 0u64;
    listing.each(|run| {
        mapped = mapped.saturating_add(copied_pages(&run));
        Ok(())
    })?;
    let mut data = Grants::new(&account);
    data.cover(mapped.saturating_add(unmapped), 0)?;
    // The layout's frames, requested under the hold. Declared before it, as
    // `data` is: a capture that fails ends the hold before it calls the
    // account to return its grants.
    let mut head = Grants::new(&account);

    let hold = Hold::take(ctx.tables, target)?;
    // The process cannot leave its quiesce point while held: one that left it
    // before may have written its memory since.
    let (notify, checkpoint) = match consent
    {
        Some(consent) =>
        {
            let notify = (consent.check)().map_err(|code| Failure::code(code, "consent"))?;
            let section = read_bootstrap(target.thread.cap(), consent.section)?;
            (notify, Some(section))
        }
        None => (CapGuard::new(0), None),
    };
    swap.next_part();
    if on_disk > 0
    {
        // Posted together, so the swap service restores the later ones while
        // the walk waits for the first.
        count(ctx, target, top)?;
    }
    let mut found = Capture::default();
    found.walk(ctx, target, top, &mut swap, &mut data)?;
    found.copy(target.thread.cap(), &mut listing, &mut data)?;
    let mut settle = THREAD_SETTLE_PAUSES;
    let section_bytes = checkpoint.map_or(0, |_| CHECKPOINT_BYTES as u64);
    let (threads, thread_bytes) = readable_threads(target, &mut settle)?;
    let tail_bytes = thread_bytes
        .checked_add(section_bytes)
        .ok_or(Failure::oom("thread-bytes"))?;
    let layout = found
        .builder
        .finish(tail_bytes)
        .map_err(refused("layout"))?;
    // The survey can have counted more than the walk found. What the data does
    // not fill goes back before the layout asks for its frames, since one seal
    // names the grants of both.
    data.keep(layout.data_pages);
    head.cover(layout.layout_pages, data.list.len())?;
    let about = About {
        target,
        threads: &threads,
        checkpoint,
    };
    write_layout(&head, &layout, &about, &mut settle)?;
    // A thread that ran on its way to a declined fault's end may have been
    // left out as one of another space: the space's end is recorded by the time
    // it arrives.
    if space_end(target) != Some(0)
    {
        return Err(Failure::code(procmgr_errors::INVALID_BADGE, "ended"));
    }
    drop(hold);

    // A complete checkpoint's object is marked as one before any reply names
    // it (docs/checkpoint-restore.md § Checkpoint).
    let mark = checkpoint.is_some() && layout.complete;
    let (handle, pages) = seal(&account, head, data)?;
    if mark && let Err(failure) = mark_checkpoint(ctx, handle, account.cap)
    {
        release_object(handle, account.budget.get(), ctx.ipc_buf);
        return Err(failure);
    }
    Ok(Captured {
        handle,
        pages,
        complete: layout.complete,
        notify,
        budget: account.budget.get(),
    })
}

/// `section` with the words the target's `ProcessInfo` names, read at
/// `section.process_info_va` through its thread `thread`: its main
/// thread's IPC buffer and its argv and env header. procmgr alone writes the
/// page, which the process maps read-only.
///
/// # Errors
/// `INVALID_BADGE` when the target ended; `OUT_OF_MEMORY` when the page
/// cannot be read otherwise.
fn read_bootstrap(thread: u64, section: Checkpoint) -> Result<Checkpoint, Failure>
{
    let mut info = core::mem::MaybeUninit::<process_abi::ProcessInfo>::zeroed();
    let len = core::mem::size_of::<process_abi::ProcessInfo>();
    // SAFETY: the span is `info`'s own, `len` bytes, no Rust reference names
    // it while the kernel writes it, and every field of `ProcessInfo` is an
    // integer, valid for any byte value.
    let copied = unsafe {
        syscall::thread_read_mem_raw(
            thread,
            section.process_info_va,
            info.as_mut_ptr().cast(),
            len,
        )
    }
    .map_err(|e| target_failure("process-info", e))?;
    if copied != len as u64
    {
        return Err(Failure::oom("process-info"));
    }
    // SAFETY: zeroed, then written in full, and any byte value is valid.
    let info = unsafe { info.assume_init() };
    Ok(Checkpoint {
        ipc_buffer_va: info.ipc_buffer_vaddr,
        args_offset: info.args_offset,
        args_bytes: info.args_bytes,
        args_count: info.args_count,
        env_offset: info.env_offset,
        env_bytes: info.env_bytes,
        env_count: info.env_count,
        ..section
    })
}

/// Why a capture failed: the code its reply carries, the step of the
/// capture that failed, and what memmgr or the kernel answered there.
#[derive(Clone, Copy)]
pub struct Failure
{
    code: u64,
    step: &'static str,
    cause: Cause,
}

/// What memmgr or the kernel answered at the step a capture failed at.
#[derive(Clone, Copy)]
enum Cause
{
    /// Nothing: procmgr refused what it was answered, or its own heap or
    /// address space refused.
    None,
    /// memmgr's refusal label.
    Label(u64),
    /// A syscall's error, an IPC call's included.
    Err(i64),
}

impl Failure
{
    /// `code` at `step`, with nothing answered.
    pub const fn code(code: u64, step: &'static str) -> Self
    {
        Self {
            code,
            step,
            cause: Cause::None,
        }
    }

    /// `OUT_OF_MEMORY` at `step`, with nothing answered.
    pub const fn oom(step: &'static str) -> Self
    {
        Self::code(procmgr_errors::OUT_OF_MEMORY, step)
    }

    /// `OUT_OF_MEMORY` at `step`, memmgr having refused with `label`.
    const fn refused(step: &'static str, label: u64) -> Self
    {
        Self {
            code: procmgr_errors::OUT_OF_MEMORY,
            step,
            cause: Cause::Label(label),
        }
    }

    /// `OUT_OF_MEMORY` at `step`, a syscall having failed with `err`.
    pub const fn failed(step: &'static str, err: i64) -> Self
    {
        Self {
            code: procmgr_errors::OUT_OF_MEMORY,
            step,
            cause: Cause::Err(err),
        }
    }

    /// The failure's reply code, the failure logged first when the code is
    /// `OUT_OF_MEMORY` ([`Failure::log`]). Called with no hold and no
    /// lock taken.
    pub fn reported(self) -> u64
    {
        if self.code == procmgr_errors::OUT_OF_MEMORY
        {
            self.log();
        }
        self.code
    }

    /// Log the failure: its step, and memmgr's label or the syscall's error
    /// when there is one.
    fn log(&self)
    {
        let step = self.step;
        match self.cause
        {
            Cause::None => std::os::seraph::log!(warn: "snapshot: capture failed, step={step}"),
            Cause::Label(label) =>
            {
                std::os::seraph::log!(warn: "snapshot: capture failed, step={step} label={label:#x}");
            }
            Cause::Err(err) =>
            {
                std::os::seraph::log!(warn: "snapshot: capture failed, step={step} err={err}");
            }
        }
    }
}

/// The failure at `step` for what the layout's builder refused: `LIMIT` for a
/// layout past its most entries, else `OUT_OF_MEMORY`.
fn refused(step: &'static str) -> impl Fn(Refused) -> Failure
{
    move |refused| match refused
    {
        Refused::Entries => Failure::code(procmgr_errors::LIMIT, step),
        Refused::Heap => Failure::oom(step),
        Refused::Order => Failure::oom("descriptor-order"),
    }
}

/// The failure at `step` of a syscall on the target's caps that failed with
/// `err`: a cap the kernel refuses, or a thread or space that ended, means
/// the target ended (`INVALID_BADGE`); anything else, `OUT_OF_MEMORY`.
fn target_failure(step: &'static str, err: i64) -> Failure
{
    if err == SyscallError::InvalidCapability as i64 || err == SyscallError::InvalidState as i64
    {
        Failure::code(procmgr_errors::INVALID_BADGE, step)
    }
    else
    {
        Failure::failed(step, err)
    }
}

/// Call memmgr with `msg` on procmgr's own endpoint, the request of step
/// `step`: its reply when it succeeded; `INVALID_BADGE` when memmgr answers
/// `INVALID_ARGUMENT`, which under the hold says that memmgr knows the
/// target's badge no more, the target torn down; else `OUT_OF_MEMORY`. Before
/// the hold a running target gets the same answer for a cursor its regions
/// moved across, which [`count`] tells apart.
fn memmgr_call(ctx: &Context, step: &'static str, msg: &IpcMessage) -> Result<IpcMessage, Failure>
{
    // SAFETY: `ipc_buf` is the calling worker's registered IPC buffer.
    match unsafe { ipc::ipc_call(ctx.memmgr_ep, msg, ctx.ipc_buf) }
    {
        Ok(reply) if reply.label == memmgr_errors::SUCCESS => Ok(reply),
        Ok(reply) if reply.label == memmgr_errors::INVALID_ARGUMENT =>
        {
            Err(Failure::code(procmgr_errors::INVALID_BADGE, step))
        }
        Ok(reply) => Err(Failure::refused(step, reply.label)),
        Err(e) => Err(Failure::failed(step, e)),
    }
}

/// Have memmgr post every chunk of the target on disk to the swap service and
/// count the pages it would write that no mapping shows (`CAPTURE_COUNT`),
/// over the user half up to `top`, again after each pause of
/// [`CAPTURE_PAUSE_MS`] while chunks on disk remain and `swap` goes on.
/// Returns the pages memmgr counted last, and the chunks then on disk.
fn survey(
    ctx: &Context,
    target: &Target,
    top: u64,
    swap: &mut SwapWait,
) -> Result<(u64, u64), Failure>
{
    let mut fewest = u64::MAX;
    loop
    {
        let (unmapped, on_disk) = count(ctx, target, top)?;
        let ask = if on_disk < fewest
        {
            Ask::Restored
        }
        else
        {
            Ask::Stalled
        };
        fewest = fewest.min(on_disk);
        if on_disk == 0 || !swap.goes_on(ask, crate::now_ns())
        {
            return Ok((unmapped, on_disk));
        }
        std::thread::sleep(Duration::from_millis(CAPTURE_PAUSE_MS));
    }
}

/// One `CAPTURE_COUNT` pass over the user half up to `top`: the pages memmgr
/// would write of the target's regions that no mapping shows, and its chunks
/// on disk memmgr posted. A target that changes its regions meanwhile has the
/// pass start again, a bounded number of times, and then what the last one
/// counted stands ([`CountPass`]).
///
/// # Errors
/// As [`memmgr_call`], `INVALID_BADGE` only once the target has ended.
fn count(ctx: &Context, target: &Target, top: u64) -> Result<(u64, u64), Failure>
{
    let mut pass = CountPass::default();
    while pass.at() < top
    {
        let (flags, image) = image_arg(target)?;
        let words = [
            target.memmgr_badge,
            pass.at(),
            top,
            memmgr_labels::CAPTURE_COUNT | flags,
        ];
        let reply = match call_with(ctx, "count", &words, &[], image)
        {
            Ok(reply) => reply,
            Err(failure) if failure.code == procmgr_errors::INVALID_BADGE =>
            {
                match pass.refused(space_end(target))
                {
                    Refusal::Ended => return Err(failure),
                    Refusal::Again => continue,
                    Refusal::Settled => break,
                }
            }
            Err(failure) => return Err(failure),
        };
        // memmgr moves forward on every reply; one that did not would loop.
        if !pass.add(reply.word(0), reply.word(1), reply.word(2))
        {
            return Err(Failure::oom("count-progress"));
        }
    }
    Ok(pass.found())
}

/// Call memmgr on procmgr's own endpoint ([`memmgr_call`]) with a
/// `CAPTURE_CHUNKS` request of the data words `words`, the request of step
/// `step`, carrying the caps `caps`, then `image` when there is one, and
/// return the reply. The caps are deleted whatever the outcome: a call
/// refused before memmgr received them, or a refused transfer, leaves them
/// procmgr's, and a handle the call moved is stale, its delete failing
/// harmlessly (docs/ipc-design.md § Message Format).
fn call_with(
    ctx: &Context,
    step: &'static str,
    words: &[u64],
    caps: &[u64],
    image: Option<u64>,
) -> Result<IpcMessage, Failure>
{
    let mut msg = IpcMessage::builder(memmgr_labels::CAPTURE_CHUNKS).words(0, words);
    for &cap in caps.iter().chain(image.as_slice())
    {
        msg = msg.cap(cap);
    }
    let reply = memmgr_call(ctx, step, &msg.build());
    crate::release_caps(caps);
    crate::release_caps(image.as_slice());
    reply
}

/// The `CAPTURE_IMAGE` flag and a SEND copy of the image's handle for one
/// `CAPTURE_CHUNKS` request on `target`, which memmgr deletes; no flag and
/// no cap for a target with no image.
///
/// # Errors
/// `OUT_OF_MEMORY` when the handle cannot be copied.
fn image_arg(target: &Target) -> Result<(u64, Option<u64>), Failure>
{
    let Some(image) = &target.image
    else
    {
        return Ok((0, None));
    };
    let cap = syscall::cap_derive(image.handle.cap(), syscall::RIGHTS_EP_SEND)
        .map_err(|e| Failure::failed("image-cap", e))?;
    Ok((memmgr_labels::CAPTURE_IMAGE, Some(cap)))
}

/// What a capture found under the hold: the layout as it is built, and the data
/// pages before the next page's: those the pages written took, and any passed
/// over because the grants that held them could not hold a chunk in one
/// request.
#[derive(Default)]
struct Capture
{
    builder: Builder,
    filled: u64,
}

impl Capture
{
    /// Have memmgr describe every region below `top` and write what it holds
    /// of each into the data frames after those filled (`CAPTURE_CHUNKS`),
    /// covering more frames on the account when memmgr needs them, and add
    /// each descriptor to the layout. A chunk on disk memmgr posted to the
    /// swap service is asked for again, with what follows it, after a pause
    /// of [`CAPTURE_PAUSE_MS`], while `swap` goes on; one still on disk then
    /// has its backed pages absent.
    ///
    /// # Errors
    /// As [`memmgr_call`]; [`Grants::cover`]'s code when the account refuses
    /// the frames; [`refused`]'s when the layout refuses a descriptor;
    /// `OUT_OF_MEMORY` when memmgr's reply names a descriptor of no kind, or
    /// pages it did not write.
    fn walk(
        &mut self,
        ctx: &Context,
        target: &Target,
        top: u64,
        swap: &mut SwapWait,
        data: &mut Grants<'_>,
    ) -> Result<(), Failure>
    {
        let (mut at, mut awaited) = (0u64, None);
        while at < top
        {
            let reply = self.request(ctx, target, (at, top), data)?;
            let (next, used, need) = (reply.word(0), reply.word(1), reply.word(2));
            let written = self.filled.saturating_add(used);
            let on_disk = self.add_reply(&reply, |va| {
                let ask = if awaited == Some(va)
                {
                    Ask::Stalled
                }
                else
                {
                    Ask::Restored
                };
                swap.goes_on(ask, crate::now_ns())
            })?;
            if self.filled > written || (on_disk.is_none() && self.filled != written)
            {
                return Err(Failure::oom("chunks-written"));
            }
            if on_disk.is_some()
            {
                awaited = on_disk;
                at = on_disk.unwrap_or(at);
                std::thread::sleep(Duration::from_millis(CAPTURE_PAUSE_MS));
                continue;
            }
            swap.over();
            if need > 0
            {
                // memmgr stopped at a chunk that needs more frames than the
                // caps it was given hold. One that stopped with room for it,
                // having written nothing, would loop; after chunks it wrote,
                // the next request's caps start further on.
                if used == 0 && data.holds(self.filled, need)
                {
                    return Err(Failure::oom("chunks-progress"));
                }
                self.make_room(need, data)?;
            }
            else if next <= at
            {
                return Err(Failure::oom("chunks-progress"));
            }
            at = next;
        }
        Ok(())
    }

    /// Add the descriptors of the `CAPTURE_CHUNKS` reply `reply` to the
    /// layout, their written pages from the first data page not filled on, up
    /// to the first chunk on disk that `awaits` is told the address of and
    /// answers to wait for, which is returned: what memmgr wrote for the
    /// descriptors from it on is written over by the next request's.
    ///
    /// # Errors
    /// [`refused`]'s; `OUT_OF_MEMORY` when the reply names more descriptors
    /// than it holds, or one of no kind.
    fn add_reply(
        &mut self,
        reply: &IpcMessage,
        mut awaits: impl FnMut(u64) -> bool,
    ) -> Result<Option<u64>, Failure>
    {
        let count = usize::try_from(reply.word(3)).unwrap_or(usize::MAX);
        if count > DESCRIPTORS_MAX
        {
            return Err(Failure::oom("chunks-reply"));
        }
        for i in 0..count
        {
            let word = REPLY_WORDS.saturating_add(i.saturating_mul(DESCRIPTOR_WORDS));
            let words = [0, 1, 2, 3].map(|k| reply.word(word.saturating_add(k)));
            let added = match Descriptor::decode(words).ok_or(Failure::oom("chunks-reply"))?
            {
                Descriptor::Region(region) => self.builder.region(&region),
                Descriptor::Range { va, pages } => self.builder.range(va, pages),
                Descriptor::Chunk(chunk) =>
                {
                    if chunk.pending && awaits(chunk.va)
                    {
                        return Ok(Some(chunk.va));
                    }
                    let first = self.filled;
                    self.filled = first.saturating_add(chunk.written_pages());
                    self.builder.chunk(&chunk, first)
                }
            };
            added.map_err(refused("descriptor"))?;
        }
        Ok(None)
    }

    /// Copy every page `listing` lists outside the regions described, but
    /// those of `PAGE_RUN_NO_COPY` runs, into the data frames after those
    /// filled, in address order, and add them to the layout; a page whose copy
    /// fails takes no frame and is absent.
    ///
    /// # Errors
    /// [`Listing::each`]'s; [`Grants::cover`]'s when the account refuses the
    /// frames; [`refused`]'s; [`target_failure`]'s when a page does not read
    /// otherwise; `OUT_OF_MEMORY` when a frame does not write, or more pages
    /// are listed for the copy than were before it.
    fn copy(
        &mut self,
        thread: u64,
        listing: &mut Listing,
        data: &mut Grants<'_>,
    ) -> Result<(), Failure>
    {
        let (mut walk, mut pages) = (Outside::default(), 0u64);
        listing.each(|mut run| {
            while let Some(part) = walk.take(self.builder.regions(), &mut run)
            {
                pages = pages.saturating_add(copied_pages(&part));
            }
            Ok(())
        })?;
        data.cover(self.filled.saturating_add(pages), 0)?;
        let mut batch = Batch::new(self.filled)?;
        let mut walk = Outside::default();
        listing.each(|mut run| {
            while let Some(part) = walk.take(self.builder.regions(), &mut run)
            {
                if part.prot & PAGE_RUN_NO_COPY != 0
                {
                    self.builder.device(&part).map_err(refused("copy"))?;
                    continue;
                }
                for i in 0..part.pages
                {
                    let va = part.va.saturating_add(i.saturating_mul(PAGE_SIZE));
                    let page = batch.read(thread, va, data)?;
                    self.builder
                        .copied(va, part.prot, page)
                        .map_err(refused("copy"))?;
                }
            }
            Ok(())
        })?;
        batch.flush(data)?;
        self.filled = batch.first;
        Ok(())
    }

    /// Cover frames on the account, and pass over the data pages up to the
    /// next grant's first while needed, until the grants one request carries
    /// from the next data page hold `need` pages: a request carries at most
    /// [`DEST_CAPS`] destination caps, so a chunk can need more pages than the
    /// grants from a page in a short grant hold, its rest passed over and left
    /// unused in the object.
    ///
    /// # Errors
    /// [`Grants::cover`]'s: `LIMIT` or `OUT_OF_MEMORY` when the account
    /// refuses the frames, `OUT_OF_MEMORY` when the grants would be more than
    /// one seal names.
    fn make_room(&mut self, need: u64, data: &mut Grants<'_>) -> Result<(), Failure>
    {
        data.cover(self.filled.saturating_add(need), 0)?;
        while !data.holds(self.filled, need)
        {
            self.filled = data.next_grant(self.filled);
            data.cover(self.filled.saturating_add(need), 0)?;
        }
        Ok(())
    }

    /// One `CAPTURE_CHUNKS` request over `[at, end)`, carrying caps derived
    /// from the grants that hold the data pages after those filled, at most
    /// [`DEST_CAPS`], then the image's handle when the target has one, and
    /// memmgr's reply.
    fn request(
        &self,
        ctx: &Context,
        target: &Target,
        (at, end): (u64, u64),
        data: &Grants<'_>,
    ) -> Result<IpcMessage, Failure>
    {
        let (grants, offset) = data.at_page(self.filled);
        let (flags, image) = image_arg(target)?;
        // The request's words: the target, the range, the flags, the offset
        // into the first grant, then the pages of each grant from there.
        let mut words = [0u64; REQUEST_WORDS + DEST_CAPS];
        let (head, pages) = words.split_at_mut(REQUEST_WORDS);
        for (slot, word) in head
            .iter_mut()
            .zip([target.memmgr_badge, at, end, flags, offset])
        {
            *slot = word;
        }
        let mut derived = [0u64; DEST_CAPS];
        for (i, (grant, (slot, count))) in grants
            .iter()
            .zip(derived.iter_mut().zip(pages.iter_mut()))
            .enumerate()
        {
            let cap = match syscall::cap_derive(grant.cap, syscall::RIGHTS_MEM_MAP_RW)
            {
                Ok(cap) => cap,
                Err(e) =>
                {
                    crate::release_caps(&derived);
                    crate::release_caps(image.as_slice());
                    return Err(Failure::failed("chunks-cap", e));
                }
            };
            *slot = cap;
            *count = if i == 0
            {
                grant.pages.saturating_sub(offset)
            }
            else
            {
                grant.pages
            };
        }
        let n = grants.len().min(DEST_CAPS);
        call_with(
            ctx,
            "chunks",
            words.get(..REQUEST_WORDS.saturating_add(n)).unwrap_or(&[]),
            derived.get(..n).unwrap_or(&[]),
            image,
        )
    }
}

/// The mapped pages of the space `thread` executes in, below `top`, the top
/// of the user half, listed a call's runs at a time.
struct Listing
{
    thread: u64,
    top: u64,
    runs: Vec<PageRun>,
}

impl Listing
{
    fn new(thread: u64, top: u64) -> Result<Self, Failure>
    {
        let mut runs = Vec::new();
        runs.try_reserve_exact(usize::try_from(MAX_PAGE_RUNS).unwrap_or(1))
            .map_err(|_| Failure::oom("listing-heap"))?;
        runs.resize(runs.capacity(), PageRun::default());
        Ok(Self { thread, top, runs })
    }

    /// List the space (`SYS_THREAD_LIST_PAGES`), `f` taking each run in
    /// address order; a run may be cut where a call ended.
    ///
    /// # Errors
    /// [`target_failure`]'s when the space cannot be listed, and `f`'s.
    fn each(&mut self, mut f: impl FnMut(PageRun) -> Result<(), Failure>) -> Result<(), Failure>
    {
        let mut start = 0;
        loop
        {
            let (n, resume) = syscall::thread_list_pages(self.thread, start, &mut self.runs)
                .map_err(|e| target_failure("listing", e))?;
            for run in self.runs.get(..n).unwrap_or_default()
            {
                f(*run)?;
            }
            // The listing is complete at the top of the user half; a call
            // that did not move on would loop.
            if resume >= self.top || resume <= start
            {
                return Ok(());
            }
            start = resume;
        }
    }
}

/// Pages of the target read into procmgr's own memory, on their way to the
/// data frames.
struct Batch
{
    pages: Pages,
    /// The pages read, from the first of `pages`.
    read: usize,
    /// The data page the first of `pages` takes.
    first: u64,
}

impl Batch
{
    /// An empty batch whose first page takes data page `first`.
    fn new(first: u64) -> Result<Self, Failure>
    {
        Ok(Self {
            pages: Pages::zeroed(COPY_PAGES).ok_or(Failure::oom("copy-heap"))?,
            read: 0,
            first,
        })
    }

    /// Read the page at `va` of the space `thread` executes in
    /// (`SYS_THREAD_READ_MEM`), writing the batch to `data` once it is full.
    /// Returns the data page it takes, or `None` when it was unmapped since
    /// the listing, which takes none.
    fn read(&mut self, thread: u64, va: u64, data: &Grants<'_>) -> Result<Option<u64>, Failure>
    {
        let page = self.first.saturating_add(self.read as u64);
        match syscall::thread_read_mem(thread, va, self.pages.page_mut(self.read))
        {
            Ok(_) =>
            {}
            Err(e) if e == SyscallError::InvalidAddress as i64 => return Ok(None),
            Err(e) => return Err(target_failure("copy", e)),
        }
        self.read = self.read.saturating_add(1);
        if self.read == self.pages.count()
        {
            self.flush(data)?;
        }
        Ok(Some(page))
    }

    /// Write the pages read to `data`, and begin again after them.
    fn flush(&mut self, data: &Grants<'_>) -> Result<(), Failure>
    {
        data.write(self.first, self.pages.get(0, self.read))?;
        self.first = self.first.saturating_add(self.read as u64);
        self.read = 0;
        Ok(())
    }
}

/// The end of the target's address space (`CAP_INFO_ASPACE_END`): 0 before a
/// thread's terminal fault or exit of the space ends it, `None` once its
/// cap is revoked.
fn space_end(target: &Target) -> Option<u64>
{
    syscall::cap_info(target.aspace.cap(), syscall_abi::CAP_INFO_ASPACE_END).ok()
}

/// Under the hold, have `read` read each thread of `threads`, by its index and
/// handle, the main thread's index being 0. `read` returns whether the thread
/// read. One that did not has exited or not started, or its cap was revoked,
/// and is passed over; one that runs is read again after each pause of
/// [`CAPTURE_PAUSE_MS`] while `settle` counts one, then passed over
/// (`process_table::snapshot::unread_thread`).
///
/// # Errors
/// `INVALID_BADGE` when the process ends: a hold keeps no thread from an end
/// its fault's handler decided. `read`'s own.
fn each_thread(
    target: &Target,
    threads: impl Iterator<Item = TargetThread>,
    settle: &mut u32,
    mut read: impl FnMut(TargetThread) -> Result<bool, Failure>,
) -> Result<(), Failure>
{
    for thread in threads
    {
        while !read(thread)?
        {
            let state = syscall::cap_info(thread.cap, syscall_abi::CAP_INFO_THREAD_STATE).ok();
            // Asked after the state, as `unread_thread` requires.
            let end = space_end(target);
            let role = if thread.index == 0
            {
                Role::Main
            }
            else
            {
                Role::Registered
            };
            match unread_thread(role, state, end)
            {
                Unread::Ending =>
                {
                    return Err(Failure::code(procmgr_errors::INVALID_BADGE, "threads"));
                }
                Unread::Running if *settle > 0 =>
                {
                    *settle = settle.saturating_sub(1);
                    std::thread::sleep(Duration::from_millis(CAPTURE_PAUSE_MS));
                }
                Unread::Running | Unread::Absent => break,
            }
        }
    }
    Ok(())
}

/// The target's threads that read under the hold ([`each_thread`]), the main
/// thread first, and the bytes their records take in the layout.
fn readable_threads(target: &Target, settle: &mut u32)
-> Result<(Vec<TargetThread>, u64), Failure>
{
    let main = TargetThread {
        index: 0,
        cap: target.thread.cap(),
    };
    let mut out = Vec::new();
    out.try_reserve_exact(target.registered.len().saturating_add(1))
        .map_err(|_| Failure::oom("threads-heap"))?;
    let mut total = 0u64;
    let all = core::iter::once(main).chain(target.registered.iter().copied());
    each_thread(target, all, settle, |thread| {
        // The image's size comes with any of its bytes.
        let Ok(read) = syscall::thread_read_regs(thread.cap, 0, &mut [0u8; 8])
        else
        {
            return Ok(false);
        };
        let regs = read.size.min(REGS_SIZE as u64);
        total = record_bytes(regs, read.size.saturating_sub(regs))
            .and_then(|n| total.checked_add(n))
            .ok_or(Failure::oom("thread-bytes"))?;
        out.push(thread);
        Ok(true)
    })?;
    Ok((out, total))
}

/// Read the register image of the thread `cap` names into `image`
/// (`SYS_THREAD_READ_REGS`): the general registers, then the extended state.
/// Returns the state it is held in (`THREAD_REGS_*`), or `None` when it does
/// not read. Under a hold a thread of the target that reads once stops
/// reading only as it ends.
///
/// # Errors
/// `OUT_OF_MEMORY` when procmgr's heap refuses the image.
fn read_image(cap: u64, image: &mut Vec<u8>) -> Result<Option<u64>, Failure>
{
    image.clear();
    let mut chunk = [0u8; MAX_THREAD_MEM_COPY];
    loop
    {
        let Ok(read) = syscall::thread_read_regs(cap, image.len() as u64, &mut chunk)
        else
        {
            return Ok(None);
        };
        let part = usize::try_from(read.copied)
            .ok()
            .and_then(|n| chunk.get(..n))
            .unwrap_or_default();
        image
            .try_reserve(part.len())
            .map_err(|_| Failure::oom("threads-heap"))?;
        image.extend_from_slice(part);
        // Only a window at or past the image's end is empty.
        if part.is_empty() || image.len() as u64 >= read.size
        {
            return Ok(Some(read.held));
        }
    }
}

/// The capture's hold of the target's space, which it shares with a stop
/// and a dump (docs/process-lifecycle.md § Stop, Capture and Dump Holds),
/// standing until the value drops, which ends it on every path: the kernel's
/// hold is released then unless a stop or a dump stands.
struct Hold<'a>
{
    tables: &'a crate::process::Tables,
    badge: u64,
    aspace: u64,
}

impl<'a> Hold<'a>
{
    /// Begin a capture of `target`: hold its space, or ride the hold of a
    /// stop or a dump that stands, through its copy of the space's cap.
    fn take(tables: &'a crate::process::Tables, target: &Target) -> Result<Self, Failure>
    {
        let (badge, aspace) = (target.badge, target.aspace.cap());
        match crate::job_control::transition(tables, badge, HoldEvent::CaptureBegins, Some(aspace))
        {
            Outcome::Made(_) => Ok(Self {
                tables,
                badge,
                aspace,
            }),
            Outcome::SpaceHeld => Err(Failure::code(procmgr_errors::SPACE_HELD, "hold")),
            Outcome::Ended => Err(Failure::code(procmgr_errors::INVALID_BADGE, "hold")),
            Outcome::NotMade => Err(Failure::oom("hold")),
        }
    }
}

impl Drop for Hold<'_>
{
    fn drop(&mut self)
    {
        // A space whose teardown began refuses nothing here: its release is a
        // no-op, and a revoked cap fails the call harmlessly.
        let _ = crate::job_control::transition(
            self.tables,
            self.badge,
            HoldEvent::CaptureEnds,
            Some(self.aspace),
        );
    }
}

/// The snapshotter's memmgr SEND, on which every call is bounded, and so is
/// the time they take in all.
struct Account
{
    cap: u64,
    ipc_buf: *mut u64,
    /// What is left of [`ACCOUNT_WAIT_MS`].
    budget: Cell<WaitBudget>,
}

impl Account
{
    /// Call the account with `msg`, waiting at most
    /// [`ACCOUNT_CALL_TIMEOUT_MS`] and at most what is left of the budget;
    /// the call's error when it fails or the bound passes, and that of an
    /// unanswered call (`WouldBlock`) once the budget is spent, when no call
    /// is made. A grant it would have released then stays charged to the
    /// account, whose server is the one that did not answer.
    fn call(&self, msg: &IpcMessage) -> Result<IpcMessage, i64>
    {
        let budget = self.budget.get();
        let timeout = budget
            .call_timeout(ACCOUNT_CALL_TIMEOUT_MS)
            .ok_or(SyscallError::WouldBlock as i64)?;
        let started = crate::now_ns();
        let reply = bounded_call(self.cap, msg, self.ipc_buf, timeout);
        self.budget
            .set(budget.after_call(crate::now_ns().saturating_sub(started)));
        reply
    }
}

/// Call `cap` with `msg`, waiting at most `timeout_ms`, never 0; the call's
/// error when it fails or the bound passes.
fn bounded_call(
    cap: u64,
    msg: &IpcMessage,
    ipc_buf: *mut u64,
    timeout_ms: u32,
) -> Result<IpcMessage, i64>
{
    // SAFETY: `ipc_buf` is the calling worker's registered IPC buffer.
    unsafe { ipc::ipc_call_timeout(cap, msg, ipc_buf, timeout_ms) }
}

/// One grant of the account: its Memory cap in procmgr's `CSpace`, 0 once
/// deleted, its region id, and its pages.
struct Grant
{
    cap: u64,
    region: u64,
    pages: u64,
}

/// Grants taken on the account, in the order of the object's pages.
///
/// Invariant: every grant received is in `list` or named by `unkept` from the
/// moment its reply arrives, so [`Drop`] deletes procmgr's caps and returns
/// each to the account whatever step failed. A failure calls the account
/// nowhere else, so grants declared before a [`Hold`] return after it ends.
struct Grants<'a>
{
    account: &'a Account,
    list: Vec<Grant>,
    /// The regions of the reply [`Self::cover`] refused, its caps deleted,
    /// which go back with `list`'s: a reply names one for each cap it
    /// carries. Nothing is requested after one.
    unkept: [Option<u64>; MSG_CAP_SLOTS_MAX],
    /// Pages of every grant in `list`.
    pages: u64,
}

impl<'a> Grants<'a>
{
    fn new(account: &'a Account) -> Self
    {
        Self {
            account,
            list: Vec::new(),
            unkept: [None; MSG_CAP_SLOTS_MAX],
            pages: 0,
        }
    }

    /// Request frames on the account until the grants hold at least `pages`
    /// pages, as many runs as memmgr has. `beside` is the number of grants
    /// the capture's other list holds, which goes into the same seal.
    ///
    /// # Errors
    /// `LIMIT` when memmgr refuses a request for the max of the account's
    /// budget node or of an ancestor ([`process_table::memmgr_refusal`]);
    /// `OUT_OF_MEMORY` when a call fails, memmgr refuses a request otherwise, a
    /// reply grants more pages than were asked for, a grant's cap does not
    /// cover the pages its reply names, or the grants, those beside them
    /// included, would be more than one seal names ([`one_seal_names`]).
    fn cover(&mut self, pages: u64, beside: usize) -> Result<(), Failure>
    {
        while self.pages < pages
        {
            let want = pages.saturating_sub(self.pages).min(u64::from(u32::MAX));
            let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
                .word(0, want)
                .build();
            let reply = self
                .account
                .call(&msg)
                .map_err(|e| Failure::failed("grant", e))?;
            if reply.label != memmgr_errors::SUCCESS
            {
                crate::release_caps(reply.caps());
                return Err(Failure {
                    code: process_table::memmgr_refusal(reply.label),
                    step: "grant",
                    cause: Cause::Label(reply.label),
                });
            }
            let Some((counts, regions)) = ipc::memmgr_grant_layout(&reply)
            else
            {
                crate::release_caps(reply.caps());
                return Err(Failure::oom("grant-reply"));
            };
            let granted = counts.iter().fold(0u64, |n, c| n.saturating_add(*c));
            let refused = if granted > want
            {
                // More than was asked for would only be procmgr's to hold.
                Some("grant-excess")
            }
            else if !one_seal_names(self.list.len().saturating_add(beside), regions.len())
            {
                // Refused here, before their caps are kept, and not at the
                // seal, which comes after the hold.
                Some("grant-count")
            }
            else if reply.caps().len() == regions.len()
            {
                self.list
                    .try_reserve(regions.len())
                    .is_err()
                    .then_some("grant-heap")
            }
            else
            {
                Some("grant-reply")
            };
            if let Some(step) = refused
            {
                // None of its grants is in `list`, so `Drop` returns them by
                // their regions: a call on the account here would wait on
                // its server while the target may be held.
                crate::release_caps(reply.caps());
                for (kept, &region) in self.unkept.iter_mut().zip(regions)
                {
                    *kept = Some(region);
                }
                return Err(Failure::oom(step));
            }
            let mut whole = true;
            for ((&cap, &count), &region) in reply.caps().iter().zip(counts).zip(regions)
            {
                whole &= count != 0
                    && syscall::cap_info(cap, syscall_abi::CAP_INFO_MEMORY_SIZE)
                        .is_ok_and(|size| count.checked_mul(PAGE_SIZE) == Some(size));
                self.list.push(Grant {
                    cap,
                    region,
                    pages: count,
                });
                self.pages = self.pages.saturating_add(count);
            }
            if !whole
            {
                return Err(Failure::oom("grant-size"));
            }
        }
        Ok(())
    }

    /// Return to the account every grant past the first `pages` pages, so
    /// the object holds no whole grant it does not use.
    fn keep(&mut self, pages: u64)
    {
        let mut held = 0u64;
        let first = self
            .list
            .iter()
            .position(|g| {
                let past = held >= pages;
                held = held.saturating_add(g.pages);
                past
            })
            .unwrap_or(self.list.len());
        let rest = self.list.get(first..).unwrap_or(&[]);
        self.pages = self
            .pages
            .saturating_sub(rest.iter().fold(0, |n, g| n.saturating_add(g.pages)));
        release(self.account, rest);
        self.list.truncate(first);
    }

    /// The grants from the one holding page `index` of the grants, at most
    /// [`DEST_CAPS`], and the page's offset in the first: none when the
    /// grants hold no page `index`.
    fn at_page(&self, index: u64) -> (&[Grant], u64)
    {
        let mut base = 0u64;
        for (i, grant) in self.list.iter().enumerate()
        {
            if index < base.saturating_add(grant.pages)
            {
                let end = i.saturating_add(DEST_CAPS).min(self.list.len());
                return (
                    self.list.get(i..end).unwrap_or(&[]),
                    index.saturating_sub(base),
                );
            }
            base = base.saturating_add(grant.pages);
        }
        (&[], 0)
    }

    /// Whether the grants one request carries from page `index` ([`at_page`])
    /// hold `count` pages from it.
    fn holds(&self, index: u64, count: u64) -> bool
    {
        let (grants, offset) = self.at_page(index);
        grants
            .iter()
            .fold(0u64, |n, g| n.saturating_add(g.pages))
            .saturating_sub(offset)
            >= count
    }

    /// The first page of the grant after the one holding page `index`: the
    /// grants' pages when it is in the last, or past them.
    fn next_grant(&self, index: u64) -> u64
    {
        let mut end = 0u64;
        for grant in &self.list
        {
            end = end.saturating_add(grant.pages);
            if index < end
            {
                return end;
            }
        }
        self.pages.max(index.saturating_add(1))
    }

    /// Copy `pages`, whole pages on a page's boundary ([`Pages`]), into the
    /// grants from page `first` of them (`SYS_MEMORY_WRITE`).
    ///
    /// # Errors
    /// `OUT_OF_MEMORY` when the grants do not hold them all, or a cap does
    /// not take its part.
    fn write(&self, first: u64, pages: &[u8]) -> Result<(), Failure>
    {
        let (mut at, mut rest) = (first, pages);
        while !rest.is_empty()
        {
            let (grants, offset) = self.at_page(at);
            let grant = grants.first().ok_or(Failure::oom("write-page"))?;
            let room = grant.pages.saturating_sub(offset);
            let count = (rest.len() as u64 / PAGE_SIZE).min(room);
            let bytes = usize::try_from(count.saturating_mul(PAGE_SIZE)).unwrap_or(0);
            let (part, after) = rest
                .split_at_checked(bytes)
                .filter(|(part, _)| !part.is_empty())
                .ok_or(Failure::oom("write-page"))?;
            // SAFETY: the grants are frames the account's server gave with
            // Write, which it or a peer may write at any time, so procmgr holds
            // no Rust object and no code in them wherever they might be mapped
            // (docs/peer-writable-memory.md): it maps none of them here, and
            // reads memory a peer can write only through volatile loads.
            unsafe { syscall::memory_write(grant.cap, offset, count, part.as_ptr() as u64) }
                .map_err(|e| Failure::failed("write", e))?;
            at = at.saturating_add(count);
            rest = after;
        }
        Ok(())
    }
}

impl Drop for Grants<'_>
{
    fn drop(&mut self)
    {
        release(self.account, &self.list);
        release_regions(self.account, self.unkept.iter().flatten().copied());
    }
}

/// Delete procmgr's caps to `grants` and return them to the account
/// (`RELEASE_MEMORY_CAPS`), which takes each back once no cap names it and
/// nothing maps it.
fn release(account: &Account, grants: &[Grant])
{
    for grant in grants.iter().filter(|g| g.cap != 0)
    {
        let _ = syscall::cap_delete(grant.cap);
    }
    release_regions(account, grants.iter().map(|g| g.region));
}

/// Return the regions `ids` to the account (`RELEASE_MEMORY_CAPS`), as
/// many to a call as one names. It allocates nothing, so it runs after a
/// heap refusal too.
fn release_regions(account: &Account, mut ids: impl Iterator<Item = u64>)
{
    let mut batch = [0u64; RELEASE_IDS_PER_CALL];
    loop
    {
        let n = batch
            .iter_mut()
            .zip(ids.by_ref())
            .map(|(slot, id)| *slot = id)
            .count();
        let Some(ids) = batch.get(..n).filter(|ids| !ids.is_empty())
        else
        {
            return;
        };
        let msg = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
            .word(0, n as u64)
            .words(1, ids)
            .build();
        // The reply's outcome changes nothing here; a server that is not
        // memmgr may still have sent caps with it.
        if let Ok(reply) = account.call(&msg)
        {
            crate::release_caps(reply.caps());
        }
    }
}

/// What the layout's header, thread records and checkpoint section say
/// besides the runs: the target, whose image and load bias the header names,
/// its threads that read, and a checkpoint's section.
struct About<'a>
{
    target: &'a Target,
    threads: &'a [TargetThread],
    checkpoint: Option<Checkpoint>,
}

/// Write `layout`, with what `about` says, into the frames of `head` under
/// the hold: the regions, the runs, the thread records, each read as it is
/// written, a checkpoint's section, then the header, which counts the records
/// written.
///
/// # Errors
/// [`each_thread`]'s; [`read_image`]'s; [`Grants::write`]'s; `OUT_OF_MEMORY`
/// when procmgr's heap refuses the writer's pages.
fn write_layout(
    head: &Grants<'_>,
    layout: &Layout,
    about: &About<'_>,
    settle: &mut u32,
) -> Result<(), Failure>
{
    let mut sink = |index: u64, page: &[u8]| head.write(index, page);
    let mut writer = LayoutWriter::new(layout.layout_pages).ok_or(Failure::oom("layout-heap"))?;
    for region in &layout.regions
    {
        writer
            .put(&region.to_bytes(), &mut sink)
            .map_err(unwritten)?;
    }
    for run in layout.runs()
    {
        writer.put(&run.to_bytes(), &mut sink).map_err(unwritten)?;
    }
    let (mut thread_count, mut thread_bytes) = (0u64, 0u64);
    let (mut image, mut record) = (Vec::new(), Vec::new());
    let threads = about.threads.iter().copied();
    each_thread(about.target, threads, settle, |thread| {
        let Some(state) = read_image(thread.cap, &mut image)?
        else
        {
            return Ok(false);
        };
        encode_record(thread.index, state, &image, &mut record)?;
        writer.put(&record, &mut sink).map_err(unwritten)?;
        thread_count = thread_count.saturating_add(1);
        thread_bytes = thread_bytes.saturating_add(record.len() as u64);
        Ok(true)
    })?;
    // The section follows the thread records (`procmgr_snapshot::checkpoint_offset`).
    if let Some(section) = about.checkpoint
    {
        let mut bytes = [0u8; CHECKPOINT_BYTES];
        section
            .encode(&mut bytes, 0)
            .ok_or(Failure::oom("layout-encode"))?;
        writer.put(&bytes, &mut sink).map_err(unwritten)?;
    }
    let image = about.target.image.as_ref().map(|i| i.image);
    let flag = |set: bool, bit: u64| if set { bit } else { 0 };
    let header = Header {
        flags: flag(layout.complete, SNAPSHOT_COMPLETE)
            | flag(image.is_some(), SNAPSHOT_IMAGE)
            | flag(about.checkpoint.is_some(), SNAPSHOT_CHECKPOINT),
        layout_pages: layout.layout_pages,
        data_pages: layout.data_pages,
        region_count: layout.regions.len() as u64,
        run_count: layout.run_count(),
        image: image.unwrap_or(Image {
            hash: [0; IMAGE_HASH_BYTES],
            len: 0,
        }),
        load_bias: about.target.load_bias,
        thread_count,
        thread_bytes,
    };
    writer.finish(&header, &mut sink).map_err(unwritten)
}

/// The failure of a write of the layout: the frames' own, or a layout that
/// outgrew the pages it was sized for.
fn unwritten(error: WriteError<Failure>) -> Failure
{
    match error
    {
        WriteError::Room => Failure::oom("layout-room"),
        WriteError::Sink(failure) => failure,
    }
}

/// Encode into `out` the record of the thread at `index`, held in `state`, with
/// the register image `image`: the general registers, then the extended state.
///
/// # Errors
/// `OUT_OF_MEMORY` when procmgr's heap refuses the record.
fn encode_record(index: u64, state: u64, image: &[u8], out: &mut Vec<u8>) -> Result<(), Failure>
{
    let (regs, ext) = image.split_at(image.len().min(REGS_SIZE));
    let record = ThreadRecord {
        index,
        state,
        regs,
        ext,
    };
    let len = record
        .bytes()
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(Failure::oom("thread-bytes"))?;
    out.clear();
    out.try_reserve(len)
        .map_err(|_| Failure::oom("threads-heap"))?;
    out.resize(len, 0);
    record
        .encode(out, 0)
        .map(|_| ())
        .ok_or(Failure::oom("layout-encode"))
}

/// Seal `head` and `data`, in that order, into one memory object on the
/// account (`memmgr_labels::SEAL_OBJECT`), and return its handle and pages.
/// procmgr's caps are deleted first, so the frames pass memmgr's quiescence
/// check; a seal that fails returns the grants to the account.
fn seal(
    account: &Account,
    mut head: Grants<'_>,
    mut data: Grants<'_>,
) -> Result<(u64, u64), Failure>
{
    let count = head.list.len().saturating_add(data.list.len());
    if count as u64 > memmgr_labels::SEAL_OBJECT_MAX_GRANTS
    {
        return Err(Failure::oom("seal-count"));
    }
    let mut msg = IpcMessage::builder(memmgr_labels::SEAL_OBJECT).word(0, count as u64);
    for (i, grant) in head.list.iter_mut().chain(&mut data.list).enumerate()
    {
        // Zeroed once deleted: a slot freed here may hold another worker's cap
        // by the time a failed seal's grants are released.
        let _ = syscall::cap_delete(grant.cap);
        grant.cap = 0;
        // `i` is below `count`, at most `SEAL_OBJECT_MAX_GRANTS`.
        msg = msg.word(i.saturating_add(1), grant.region);
    }
    let reply = account
        .call(&msg.build())
        .map_err(|e| Failure::failed("seal", e))?;
    let ([pages], [handle]) = reply::take(&reply, &SEAL_REFUSALS).map_err(|fault| match fault
    {
        Fault::Refused(label) => Failure::refused("seal", label),
        Fault::Malformed => Failure::oom("seal-reply"),
    })?;
    // The grants are the object's now, and their ids name nothing.
    head.list.clear();
    data.list.clear();
    Ok((handle, pages))
}

/// Have memmgr mark the object `handle` names as a checkpoint
/// (`memmgr_labels::MARK_CHECKPOINT`), on procmgr's own memmgr endpoint,
/// with SEND copies of the handle and of `account`, which memmgr deletes.
///
/// # Errors
/// `NOT_RESTORABLE` when memmgr refuses the mark: the account is not a SEND
/// on memmgr's endpoint naming the record that sealed the object;
/// `OUT_OF_MEMORY` when a copy cannot be derived or the call fails.
fn mark_checkpoint(ctx: &Context, handle: u64, account: u64) -> Result<(), Failure>
{
    let copy = |cap| {
        syscall::cap_derive(cap, syscall::RIGHTS_EP_SEND)
            .map(CapGuard::new)
            .map_err(|e| Failure::failed("mark-cap", e))
    };
    let (handle, account) = (copy(handle)?, copy(account)?);
    let msg = IpcMessage::builder(memmgr_labels::MARK_CHECKPOINT)
        .cap(handle.cap())
        .cap(account.cap())
        .build();
    // SAFETY: `ipc_buf` is the calling worker's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(ctx.memmgr_ep, &msg, ctx.ipc_buf) };
    // The guards delete both copies whatever the outcome: a copy the call
    // moved to memmgr is stale, its delete failing harmlessly even when its
    // slot holds another cap by now (docs/capability-model.md), and one a
    // failed call or a refused transfer left procmgr's is freed.
    drop((handle, account));
    let reply = reply.map_err(|e| Failure::failed("mark", e))?;
    match reply.label
    {
        memmgr_errors::SUCCESS => Ok(()),
        memmgr_errors::INVALID_ARGUMENT =>
        {
            Err(Failure::code(procmgr_errors::NOT_RESTORABLE, "mark"))
        }
        label => Err(Failure::refused("mark", label)),
    }
}

/// Drop the object `handle` names (`OBJECT_RELEASE`) and delete the handle:
/// the reply that would have carried it did not reach the snapshotter, or
/// memmgr refused a checkpoint's mark ([`mark_checkpoint`]). The call waits at
/// most what `budget`, the capture's own ([`Captured::budget`]), has left;
/// once it is spent only the handle is deleted, and the object stays charged to
/// the account, whose server is the one that did not answer.
pub fn release_object(handle: u64, budget: WaitBudget, ipc_buf: *mut u64)
{
    let object = Account {
        cap: handle,
        ipc_buf,
        budget: Cell::new(budget),
    };
    if let Ok(reply) = object.call(&IpcMessage::builder(memmgr_labels::OBJECT_RELEASE).build())
    {
        crate::release_caps(reply.caps());
    }
    let _ = syscall::cap_delete(handle);
}
