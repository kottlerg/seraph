// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/blockd/src/read.rs

//! Reading a block server's disks: which disks it serves (`BLK_GET_DISK`) and
//! each one's partition table, on a thread of its own for each server
//! ([`read_server`]), block-device I/O wrapped around the pure [`gpt`] format
//! parser.
//!
//! A block server is less trusted than blockd, so every request to one goes
//! through [`BlockCalls`], which bounds the wait and takes the reply whole
//! ([`ipc::reply::take`]); reading one disk's table is one wait. The server answers
//! the registration of a region before devmgr has mapped it, and answers while a
//! system sleep holds its device, so a disk that serves no read yet is told apart
//! from one whose server failed: it is given up for now and read once its turn
//! comes again ([`UnreadDisk`]).
//!
//! Block reads use [`BLK_READ_REGION`](ipc::blk_labels::BLK_READ_REGION): one
//! scratch page, taken from memmgr for each disk ([`Scratch`]), is registered
//! as a region on the disk's whole-disk cap before its table is read and
//! unregistered after (`BLK_REGISTER_REGION`, `BLK_UNREGISTER_REGION`), and
//! then given back to memmgr. A server that keeps its way to the page, whatever
//! it answered, reaches nothing another disk's table is read through. Each block
//! lands at offset 0 of the scratch page; blockd copies one logical block from
//! there into a stack buffer and parses only the copy. The logical block size, the
//! unit of every GPT LBA, and the device's length, whose last LBA holds the backup
//! GPT header, come from the server's
//! [`BLK_GET_GEOMETRY`](ipc::blk_labels::BLK_GET_GEOMETRY) before the header
//! is read.

use std::cell::Cell;
use std::collections::VecDeque;
use std::os::seraph::{ReservedRange, reserve_pages, startup_info, unreserve_pages};
use std::sync::Arc;
use std::time::{Duration, Instant};

use blockd::READ_WAIT;
use gpt::{
    BlockRead, DiskGpt, GptCopy, GptEntry, GptFault, PartitionList, Patience, read_gpt_waiting,
};
use ipc::blk_location::{SUB_LOCATION_WORDS, SubLocation};
use ipc::blk_region::{self, Mapped, Seen};
use ipc::blockd_labels::{DiskId, MAX_DISKS_PER_SERVER, MAX_PARTITIONS, PartitionRecord};
use ipc::{IpcMessage, blk_errors, blk_labels, memmgr_errors, memmgr_labels, reply};
use syscall_abi::{MAP_WRITABLE, SyscallError};

use crate::{Blockd, OwnedCap};

const _: () = assert!(
    gpt::MAX_PARTITIONS == MAX_PARTITIONS,
    "a table the parser takes does not fit the protocol"
);

/// How long a reader with no memory for its next step waits before it asks again.
const MEMORY_WAIT: Duration = Duration::from_secs(1);

/// Byte offset in the scratch page's region where each GPT block read lands
/// (`BLK_READ_REGION`'s `data[2]`).
const SECTOR_OFFSET_IN_MEMORY: u64 = 0;

/// Why a request to a block driver gave no result.
#[derive(Clone, Copy, Debug)]
pub enum BlockFault
{
    /// The call failed with this code; `WouldBlock` when the driver did not
    /// answer in time.
    Call(i64),
    /// The driver's reply carries no result.
    Reply(reply::Fault),
}

impl core::fmt::Display for BlockFault
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Self::Call(err) => write!(f, "err={err}"),
            Self::Reply(fault) => fault.fmt(f),
        }
    }
}

/// The time a block driver has to answer the requests made through one: together
/// they take at most [`blk_labels::BLK_ANSWER_TIMEOUT_MS`], so a driver that
/// answers each one late gains no more time than one that answers none. The time
/// between two requests is blockd's own and is not counted.
pub struct BlockCalls
{
    /// What is left of the time.
    left: Cell<Duration>,
    /// The calling thread's registered IPC buffer page.
    ipc_buf: *mut u64,
}

impl BlockCalls
{
    /// The whole time, on the thread whose registered IPC buffer page is
    /// `ipc_buf`.
    pub fn new(ipc_buf: *mut u64) -> Self
    {
        let bound = Duration::from_millis(u64::from(blk_labels::BLK_ANSWER_TIMEOUT_MS));
        Self::resume(ipc_buf, bound)
    }

    /// What an earlier wait on the driver left of its time
    /// ([`BlockCalls::left`]), on the thread whose registered IPC buffer page is
    /// `ipc_buf`.
    fn resume(ipc_buf: *mut u64, left: Duration) -> Self
    {
        Self {
            left: Cell::new(left),
            ipc_buf,
        }
    }

    /// What is left of the driver's time.
    fn left(&self) -> Duration
    {
        self.left.get()
    }

    /// Send `msg` on `cap`, a cap on a block driver's endpoint, and return the
    /// `WORDS` data words and `CAPS` capabilities of its success reply, which
    /// the caller then owns.
    ///
    /// # Errors
    ///
    /// [`BlockFault`], with every capability of the reply deleted, for a
    /// refusal, a reply of another shape and a driver that does not answer
    /// before its time is over, whose late reply fails at the driver.
    pub fn call<const WORDS: usize, const CAPS: usize>(
        &self,
        cap: u64,
        msg: &IpcMessage,
    ) -> Result<([u64; WORDS], [u64; CAPS]), BlockFault>
    {
        let left = self.left.get();
        let start = Instant::now();
        // SAFETY: self.ipc_buf is the calling thread's registered IPC buffer
        // page (`Self::new`).
        let answer = unsafe { ipc::ipc_call_within(cap, msg, self.ipc_buf, Some(left)) };
        self.left.set(left.saturating_sub(start.elapsed()));
        let answer = answer.map_err(BlockFault::Call)?;
        reply::take(&answer, &blk_labels::REFUSALS).map_err(BlockFault::Reply)
    }
}

/// The page one disk's GPT reads land in, taken from memmgr for that disk and
/// given back after it ([`Scratch::give_back`]). The disk's driver holds a
/// derivation of its cap from its registration on, and no other disk is read
/// through it.
struct Scratch
{
    /// The page's Memory cap, which blockd keeps to itself.
    cap: u64,
    /// The page's address, where it is mapped in blockd's address space.
    range: ReservedRange,
    /// The id memmgr names the page by.
    region: u64,
    /// blockd's address space.
    self_aspace: u64,
}

impl Scratch
{
    /// Take a page from memmgr (`memmgr_ep`) and map it into `self_aspace`.
    /// `None` when there is no page or no address for it, or it cannot be
    /// mapped; the attempt then keeps none of them.
    fn take(memmgr_ep: u64, self_aspace: u64, ipc_buf: *mut u64) -> Option<Self>
    {
        let range = reserve_pages(1).ok()?;
        let Some((cap, region)) = request_one_page(memmgr_ep, ipc_buf)
        else
        {
            unreserve_pages(range);
            return None;
        };
        let va = range.va_start();
        // SAFETY: `va` is a fresh page reservation from the per-process arena,
        // owned here until `give_back` unmaps it: VA no Rust object or IPC
        // page occupies.
        let mapped =
            unsafe { std::os::seraph::mem_map_funded(cap, self_aspace, va, 0, 1, MAP_WRITABLE) };
        if mapped.is_err()
        {
            let _ = syscall::cap_delete(cap);
            release_page(region, ipc_buf);
            unreserve_pages(range);
            return None;
        }
        Some(Self {
            cap,
            range,
            region,
            self_aspace,
        })
    }

    /// Unmap the page, delete its cap and give the frame back to memmgr, which
    /// grants it to no one while any process maps it or holds a cap to it
    /// (services/memmgr/docs/memory-pool.md § Reclamation). So a driver that
    /// keeps its mapping or its cap, whatever it answered, keeps a frame
    /// nothing else is read from, and one page of blockd's charge with it, for
    /// at most each disk served, since a blockd reads each once.
    fn give_back(self, ipc_buf: *mut u64)
    {
        // SAFETY: the page at `va` was mapped by `take`, and what read it
        // (`read_block_sector`) copied from it and kept no reference.
        let unmapped = unsafe { syscall::mem_unmap(self.self_aspace, self.range.va_start(), 1) };
        let _ = syscall::cap_delete(self.cap);
        release_page(self.region, ipc_buf);
        match unmapped
        {
            Ok(()) => unreserve_pages(self.range),
            // The mapping stands, so its address is not free for another; the
            // frame waits in memmgr as one a driver keeps does.
            Err(e) => std::os::seraph::log!(warn: "a scratch page was not unmapped, err={e}"),
        }
    }
}

/// How often a disk that stays unread is logged.
const UNREAD_LOG_PERIOD: Duration = Duration::from_secs(60);

/// A disk whose table is not read yet, its scratch page registered. It stays so
/// while the server waits for devmgr to map the page, or a system sleep holds the
/// disk, so the disk takes no more of its server than one region however long that
/// lasts.
struct UnreadDisk
{
    id: DiskId,
    /// Room for its partitions.
    list: PartitionList,
    scratch: Scratch,
    /// The region the scratch page is registered as, and its liveness cap.
    region: u64,
    liveness: u64,
    block_size: usize,
    blocks: u64,
    /// What is left of its server's time to answer ([`BlockCalls`]).
    left: Duration,
    /// When it was logged last.
    logged: Option<Instant>,
}

/// What a step of reading a disk came to.
enum Read
{
    /// Its partitions; none, logged, for a table that could not be read.
    Partitions(Vec<PartitionRecord>),
    /// Its server serves no read yet.
    Unread(UnreadDisk),
}

impl UnreadDisk
{
    /// Read the disk's GPT once its driver serves reads into its scratch page,
    /// waiting at most `patience` for that in all, and give the page back. The
    /// driver is asked once even when `patience` is zero. A disk whose region was
    /// refused, or whose driver is gone or answered too late, is logged and has no
    /// partitions.
    fn read(mut self, patience: Duration, ipc_buf: *mut u64) -> Read
    {
        let id = self.id;
        let calls = BlockCalls::resume(ipc_buf, self.left);
        let start = Instant::now();
        let mut patience = Patience::new(patience, || start.elapsed());
        let msg = IpcMessage::new(blk_labels::BLK_REGION_STATE);
        let wait = || {
            let look = |ms: u64| match ms
            {
                // What is pending now, which takes no time.
                0 => blk_region::look(self.liveness, 0),
                _ => patience
                    .look(ms)
                    .map_or(Seen::TimeUp, |ms| blk_region::look(self.liveness, ms)),
            };
            let ask = || match calls.call::<0, 0>(self.region, &msg)
            {
                Ok(_) => Some(ipc::blk_errors::SUCCESS),
                Err(BlockFault::Reply(reply::Fault::Refused(code))) => Some(code),
                Err(BlockFault::Reply(reply::Fault::Malformed) | BlockFault::Call(_)) => None,
            };
            match blk_region::mapped(look, ask)
            {
                Mapped::Ready => Ok(()),
                state @ (Mapped::Refused(_) | Mapped::Ended | Mapped::Gone | Mapped::Waiting) =>
                {
                    Err(state)
                }
            }
        };
        let scratch_va = self.scratch.range.va_start();
        let read = read_gpt_waiting(
            self.block_size,
            self.blocks,
            &mut self.list,
            wait,
            |lba, block| read_block_sector(&calls, self.region, lba, block, scratch_va),
        );
        let partitions = match read
        {
            Ok(read) => used_entries(id, read),
            Err(Mapped::Waiting) =>
            {
                self.left = calls.left();
                if self
                    .logged
                    .is_none_or(|at| at.elapsed() >= UNREAD_LOG_PERIOD)
                {
                    std::os::seraph::log!(
                        warn: "disk {id}: not read yet: its driver waits for devmgr to map \
                               a page for the device, or a system sleep holds the disk"
                    );
                    self.logged = Some(Instant::now());
                }
                return Read::Unread(self);
            }
            Err(state) =>
            {
                std::os::seraph::log!(
                    warn: "disk {id}: GPT parse failed: scratch region not mapped, {state:?}"
                );
                Vec::new()
            }
        };
        unregister_scratch(id, &calls, self.region, self.liveness);
        self.scratch.give_back(ipc_buf);
        Read::Partitions(partitions)
    }
}

/// A server's disks, in the order of their numbers.
struct Listing
{
    /// Whether the server said where its first disk sits beneath the controller.
    first_placed: bool,
    /// Where that is; `None` on a server of one disk, which is the controller's.
    first: Option<SubLocation>,
    /// The others, numbered from 1.
    further: Vec<(Option<SubLocation>, Arc<OwnedCap>)>,
}

/// List the disks of the block server `source`, whose first disk's whole-disk cap is
/// `first`, and read the partition table of each into the registry; the body of the
/// server's reader thread. It ends once every table is read, or its server is gone.
///
/// A disk whose server serves no read within [`READ_WAIT`] is given up for now and
/// its turn comes again after the others', for as long as that lasts. A server whose
/// listing ends early, logged, keeps the disks listed so far; one that does not say
/// where its first disk sits has that disk held with no partition, since no role
/// may be resolved on a disk whose place is unknown.
pub fn read_server(rt: &'static Blockd, source: u64, first: &Arc<OwnedCap>)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut listing = list_disks(source, first.0, ipc_buf);
    let caps: Vec<Arc<OwnedCap>> = with_memory(source, || {
        let mut caps = Vec::new();
        caps.try_reserve_exact(listing.further.len().saturating_add(1))
            .ok()?;
        caps.push(Arc::clone(first));
        caps.extend(listing.further.iter().map(|(_, cap)| Arc::clone(cap)));
        Some(caps)
    });
    let listed = with_memory(source, || {
        let now = rt.now();
        rt.lock()
            .disks
            .list(source, listing.first, &mut listing.further, now)
            .ok()
    });
    rt.changed.notify_all();
    if !listed
    {
        return;
    }
    if caps.len() > 1
    {
        std::os::seraph::log!("block server {source}: disks={}", caps.len());
    }

    let mut unread: VecDeque<UnreadDisk> = with_memory(source, || {
        let mut unread = VecDeque::new();
        unread.try_reserve_exact(caps.len()).ok()?;
        Some(unread)
    });
    for (number, cap) in (0..).zip(&caps)
    {
        let id = DiskId { source, number };
        let read = if number == 0 && !listing.first_placed
        {
            Read::Partitions(Vec::new())
        }
        else
        {
            open_disk(rt, id, cap.0, ipc_buf)
        };
        settle(rt, id, read, &mut unread);
    }
    drop(caps);
    while let Some(disk) = unread.pop_front()
    {
        let id = disk.id;
        let read = disk.read(READ_WAIT, ipc_buf);
        settle(rt, id, read, &mut unread);
    }
}

/// Record what a step of reading the disk `id` came to, and put one still unread at
/// the back of `unread`, which has room for every disk of the server.
fn settle(rt: &Blockd, id: DiskId, read: Read, unread: &mut VecDeque<UnreadDisk>)
{
    match read
    {
        Read::Partitions(partitions) => rt.lock().disks.hold(id, partitions, rt.now()),
        Read::Unread(disk) =>
        {
            unread.push_back(disk);
            rt.lock().disks.give_up(id, rt.now());
        }
    }
    rt.changed.notify_all();
}

/// What `take` gives once the heap, or memmgr, has the memory it needs; the first
/// failure is logged. A reader keeps its disks unread meanwhile, so none is lost to
/// a shortage that passes.
fn with_memory<T>(source: u64, mut take: impl FnMut() -> Option<T>) -> T
{
    let mut logged = false;
    loop
    {
        if let Some(taken) = take()
        {
            return taken;
        }
        if !core::mem::replace(&mut logged, true)
        {
            std::os::seraph::log!(warn: "block server {source}: no memory to read its disks");
        }
        std::thread::sleep(MEMORY_WAIT);
    }
}

/// Ask the server behind `cap`, its first disk's whole-disk cap, for each of its
/// disks (`BLK_GET_DISK`), at most [`MAX_DISKS_PER_SERVER`], in one [`BlockCalls`]
/// wait. Any answer but a disk or the end of them, logged, ends the listing.
fn list_disks(source: u64, cap: u64, ipc_buf: *mut u64) -> Listing
{
    let calls = BlockCalls::new(ipc_buf);
    let ask = |number| {
        IpcMessage::builder(blk_labels::BLK_GET_DISK)
            .word(0, number)
            .build()
    };
    let place = |number, words: [u64; SUB_LOCATION_WORDS]| {
        let place =
            SubLocation::from_words(words).ok_or(BlockFault::Reply(reply::Fault::Malformed))?;
        if let Some(at) = place
        {
            let (text, len) = at.text();
            let text = text.get(..len).unwrap_or_default();
            std::os::seraph::log!(
                "disk {}: at {} beneath its controller",
                DiskId { source, number },
                core::str::from_utf8(text).unwrap_or_default()
            );
        }
        Ok(place)
    };
    let mut listing = Listing {
        first_placed: false,
        first: None,
        further: Vec::new(),
    };
    match calls
        .call(cap, &ask(0))
        .and_then(|(words, [])| place(0, words))
    {
        Ok(at) =>
        {
            listing.first_placed = true;
            listing.first = at;
        }
        Err(e) =>
        {
            std::os::seraph::log!(warn: "block server {source}: disk 0 not listed, {e}");
            return listing;
        }
    }
    for number in 1..MAX_DISKS_PER_SERVER
    {
        with_memory(source, || listing.further.try_reserve(1).ok());
        let answer = calls.call(cap, &ask(number)).and_then(|(words, [disk])| {
            let disk = OwnedCap(disk);
            Ok((place(number, words)?, Arc::new(disk)))
        });
        match answer
        {
            Ok(disk) => listing.further.push(disk),
            Err(BlockFault::Reply(reply::Fault::Refused(blk_errors::OUT_OF_BOUNDS))) =>
            {
                return listing;
            }
            Err(e) =>
            {
                std::os::seraph::log!(warn: "block server {source}: disk {number} not listed, {e}");
                return listing;
            }
        }
    }
    let past = calls.call::<SUB_LOCATION_WORDS, 1>(cap, &ask(MAX_DISKS_PER_SERVER));
    if let Ok((_, [disk])) = past
    {
        drop(OwnedCap(disk));
        std::os::seraph::log!(
            warn: "block server {source}: disks past {MAX_DISKS_PER_SERVER} are not read"
        );
    }
    listing
}

/// Register a scratch page with the server of the disk `id`, reached by `blk_ep`, and
/// read the disk's table once the server serves reads. A disk whose geometry cannot
/// be read, or whose server refuses the registration, is logged and has no
/// partition, as is one whose server did not answer in time.
fn open_disk(rt: &Blockd, id: DiskId, blk_ep: u64, ipc_buf: *mut u64) -> Read
{
    let calls = BlockCalls::new(ipc_buf);
    let Some((block_size, blocks)) = query_geometry(id, &calls, blk_ep)
    else
    {
        std::os::seraph::log!(warn: "disk {id}: GPT parse failed: no supported block geometry");
        return Read::Partitions(Vec::new());
    };
    let (list, scratch) = with_memory(id.source, || {
        Some((
            PartitionList::reserve()?,
            Scratch::take(rt.memmgr_ep, rt.self_aspace, ipc_buf)?,
        ))
    });
    let Some((region, liveness)) = register_scratch(id, &calls, blk_ep, scratch.cap)
    else
    {
        std::os::seraph::log!(warn: "disk {id}: GPT parse failed: no scratch region");
        scratch.give_back(ipc_buf);
        return Read::Partitions(Vec::new());
    };
    let disk = UnreadDisk {
        id,
        list,
        scratch,
        region,
        liveness,
        block_size,
        blocks,
        left: calls.left(),
        logged: None,
    };
    disk.read(READ_WAIT, ipc_buf)
}

/// Acquire one single-page run from memmgr: its Memory cap and region id.
fn request_one_page(memmgr_ep: u64, ipc_buf: *mut u64) -> Option<(u64, u64)>
{
    let arg = 1u64 | (u64::from(memmgr_labels::REQUIRE_CONTIGUOUS) << 32);
    let req = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, arg)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr_ep, &req, ipc_buf) }.ok()?;
    if reply.label != memmgr_errors::SUCCESS
    {
        return None;
    }
    match (reply.caps(), ipc::memmgr_grant_layout(&reply))
    {
        (&[cap], Some((&[1], &[region]))) => Some((cap, region)),
        _ => None,
    }
}

/// The device's logical block size and its length in those blocks, from
/// `BLK_GET_GEOMETRY` on the whole-disk cap, or `None`, logged, when the
/// driver gives none or replies a size the GPT parser does not take.
fn query_geometry(id: DiskId, calls: &BlockCalls, blk_ep: u64) -> Option<(usize, u64)>
{
    let msg = IpcMessage::new(blk_labels::BLK_GET_GEOMETRY);
    let ([size, blocks], []) = match calls.call(blk_ep, &msg)
    {
        Ok(geometry) => geometry,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "disk {id}: BLK_GET_GEOMETRY failed, {e}");
            return None;
        }
    };
    let size = usize::try_from(size).ok()?;
    gpt::is_block_size(size).then_some((size, blocks))
}

/// Register the scratch page, Memory cap `scratch_cap`, as a region on disk
/// `id`'s whole-disk cap `blk_ep` (`BLK_REGISTER_REGION`, the device
/// reading and writing it), lending the driver a derivation of the cap: the
/// region cap and the liveness cap. blockd keeps `scratch_cap` itself. `None`,
/// logged, when the derivation failed or the driver gave no region; it may
/// hold the derivation all the same.
fn register_scratch(
    id: DiskId,
    calls: &BlockCalls,
    blk_ep: u64,
    scratch_cap: u64,
) -> Option<(u64, u64)>
{
    let Ok(lent) = syscall::cap_derive(scratch_cap, syscall::RIGHTS_MEM_MAP_RW)
    else
    {
        std::os::seraph::log!(warn: "disk {id}: scratch page derivation failed");
        return None;
    };
    let msg = IpcMessage::builder(blk_labels::BLK_REGISTER_REGION)
        .word(0, blk_labels::REGION_DEVICE_READS_WRITES)
        .cap(lent)
        .build();
    let registered = calls.call(blk_ep, &msg);
    // A failed call moves no cap unless the driver had received it, and an
    // answered one moved the derivation unless the kernel refused the
    // transfer, which leaves it blockd's (docs/ipc-design.md § Message Format).
    // A moved derivation's handle is stale, so its delete fails closed; the
    // driver keeps or deletes what it received.
    let _ = syscall::cap_delete(lent);
    registered
        .map(|([], [region, liveness])| (region, liveness))
        .inspect_err(|e| {
            std::os::seraph::log!(warn: "disk {id}: BLK_REGISTER_REGION failed, {e}");
        })
        .ok()
}

/// Unregister the scratch page's region (`BLK_UNREGISTER_REGION` on its
/// region cap `region`) and delete that cap and `liveness`: when the call
/// fails, logged, the deletion of the liveness cap ends
/// the region as the client's lease end does
/// (shared/blk-server/README.md § Label 6). The driver answers before the
/// device's access has ended, and blockd does not wait for that end, nor does the
/// answer decide anything: the page goes back to memmgr either way, which grants it
/// to no one while the device may reach it ([`Scratch::give_back`]).
fn unregister_scratch(id: DiskId, calls: &BlockCalls, region: u64, liveness: u64)
{
    let msg = IpcMessage::new(blk_labels::BLK_UNREGISTER_REGION);
    if let Err(e) = calls.call::<0, 0>(region, &msg)
    {
        std::os::seraph::log!(warn: "disk {id}: BLK_UNREGISTER_REGION failed, {e}");
    }
    let _ = syscall::cap_delete(region);
    let _ = syscall::cap_delete(liveness);
}

/// Read one logical block, `buf.len()` bytes, at whole-disk LBA `lba` into
/// the scratch page through its region cap `region` (`BLK_READ_REGION`), and
/// copy it from there into `buf`. The device may write the region at any time
/// during the registration, so blockd parses only this copy (single fetch,
/// docs/storage.md § fs ↔ block IPC Contract). The driver answers
/// `REGION_PENDING` while a system sleep holds the disk.
fn read_block_sector(
    calls: &BlockCalls,
    region: u64,
    lba: u64,
    buf: &mut [u8],
    scratch_va: u64,
) -> BlockRead
{
    let msg = IpcMessage::builder(blk_labels::BLK_READ_REGION)
        .word(0, lba)
        .word(1, 1)
        .word(2, SECTOR_OFFSET_IN_MEMORY)
        .build();
    match calls.call(region, &msg)
    {
        Ok(([], [])) =>
        {}
        Err(BlockFault::Reply(reply::Fault::Refused(ipc::blk_errors::REGION_PENDING))) =>
        {
            return BlockRead::Pending;
        }
        Err(_) => return BlockRead::Failed,
    }
    // SAFETY: scratch_va is a single-page mapping that stands until the disk's
    // `Scratch` is given back, after this read, and the block, at
    // most MAX_BLOCK_SIZE (one page), lies in it from offset
    // SECTOR_OFFSET_IN_MEMORY. The device and its driver may write it
    // meanwhile; blockd stores nothing there and reads it only here.
    let block = unsafe {
        shmem::PeerMemory::new(
            (scratch_va + SECTOR_OFFSET_IN_MEMORY) as *const u8,
            buf.len(),
        )
    };
    match block.read(0, buf)
    {
        Ok(()) => BlockRead::Done,
        Err(_) => BlockRead::Failed,
    }
}

/// Every used partition entry of what the GPT read of disk `id` found, in
/// on-disk order, logged: the primary GPT's, or the backup's when the primary
/// fails its checks ([`gpt::read_gpt`], UEFI 2.10 § 5.3.2); none, logged, when
/// neither copy verified. The list holds every used entry of the header's
/// `num_parts` array, at most [`gpt::MAX_PARTITIONS`]: a copy whose array holds
/// more, or in which a partition leaves the usable range or overlaps another, is
/// refused as a corrupt one is.
fn used_entries(id: DiskId, read: Result<DiskGpt, [GptFault; 2]>) -> Vec<PartitionRecord>
{
    let gpt = match read
    {
        Ok(gpt) => gpt,
        Err([primary, backup]) =>
        {
            std::os::seraph::log!(
                warn: "disk {id}: GPT parse failed: primary {primary}; backup {backup}"
            );
            return Vec::new();
        }
    };
    if let (GptCopy::Backup, Some(fault)) = (gpt.copy, gpt.primary_fault)
    {
        std::os::seraph::log!(
            warn: "disk {id}: GPT: primary invalid, {fault}"
        );
    }
    for entry in &gpt.entries
    {
        std::os::seraph::log!(
            debug: "disk {id}: GPT: partition first_block={} blocks={}",
            entry.first_lba,
            entry.length_lba
        );
    }
    std::os::seraph::log!(
        "disk {id}: GPT read, partitions={} entries={}",
        gpt.entries.len(),
        gpt.header.num_parts
    );
    gpt.entries.iter().map(record_of).collect()
}

/// The record of `entry`. The parser gives no entry a record cannot hold: a used
/// one has a type GUID, a number from 1 and a range inside the 64-bit blocks.
fn record_of(entry: &GptEntry) -> PartitionRecord
{
    PartitionRecord {
        type_guid: entry.type_guid,
        unique_guid: entry.uuid,
        first_lba: entry.first_lba,
        length_lba: entry.length_lba,
        attributes: entry.attributes,
        number: entry.number,
    }
}

/// Give the page of region `region`, unmapped and its cap deleted, back to
/// memmgr, which returns its charge to blockd. A refused release is logged: the
/// page then stays charged until blockd exits.
fn release_page(region: u64, ipc_buf: *mut u64)
{
    let msg = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 1)
        .word(1, region)
        .build();
    loop
    {
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        match unsafe { ipc::ipc_call(startup_info().memmgr_endpoint, &msg, ipc_buf) }
        {
            Ok(reply) if reply.label == memmgr_errors::SUCCESS => return,
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Ok(_) | Err(_) =>
            {
                std::os::seraph::log!(warn: "a page was not given back to memmgr");
                return;
            }
        }
    }
}
