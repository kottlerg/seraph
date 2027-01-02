// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/partition.rs

//! Disk and partition discovery: devmgr's `block` class queried at every
//! instance ordinal, at startup from the first and before each later role
//! lookup (a `MOUNT`, a `GET_SWAP_PARTITION`) from the first not yet
//! seen, block-device I/O wrapped around the pure [`gpt`]
//! format parser on each disk found, and the probe that tells a held disk
//! present from removed.
//!
//! This module owns the IPC — querying devmgr for each block driver and where
//! its device sits, allocating a scratch page, registering it with each
//! disk's block driver and reading through it, and copying each block out —
//! and delegates every decode of the (untrusted) on-disk GPT structures, and
//! the role resolution, to the host-tested [`gpt`] crate.
//!
//! A block driver is less trusted than vfsd, so every request to one goes
//! through [`BlockCalls`], which bounds the wait and takes the reply whole
//! ([`ipc::reply::take`]); reading one disk's GPT is one wait. The driver answers
//! the registration of a region before devmgr has mapped it, and answers while a
//! system sleep holds its device, so a disk that serves no read yet is told apart
//! from one whose driver failed: it is kept aside and read by a later discovery
//! ([`UnreadDisk`]).
//!
//! Block reads use [`BLK_READ_REGION`](ipc::blk_labels::BLK_READ_REGION): one
//! scratch page, taken from memmgr for each disk ([`Scratch`]), is registered
//! as a region on the disk's whole-disk cap before its GPT is read and
//! unregistered after (`BLK_REGISTER_REGION`, `BLK_UNREGISTER_REGION`), and
//! then given back to memmgr. A driver that keeps its way to the page, whatever
//! it answered, reaches nothing another disk's GPT is read through. Each block
//! lands at offset 0 of the scratch page; vfsd copies one logical block from
//! there into a stack buffer and parses only the copy. The logical
//! block size, the unit of every GPT LBA, and the device's length, whose last
//! LBA holds the backup GPT header, come from the driver's
//! [`BLK_GET_GEOMETRY`](ipc::blk_labels::BLK_GET_GEOMETRY) before the header
//! is read.

use std::cell::Cell;
use std::os::seraph::{ReservedRange, reserve_pages, unreserve_pages};
use std::time::{Duration, Instant};

use gpt::{
    BlockRead, DiskGpt, GptCopy, GptEntry, GptFault, PartitionList, Patience, read_gpt_waiting,
};
use ipc::blk_region::{self, Mapped, Seen};
use ipc::blockd_labels::PartitionRecord;
use ipc::devmgr_labels::PciLocation;
use ipc::{
    ClassCallError, IpcMessage, blk_labels, devmgr_errors, memmgr_errors, memmgr_labels, reply,
};
use syscall_abi::MAP_WRITABLE;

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
/// between two requests is vfsd's own and is not counted.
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
    /// The page's Memory cap, which vfsd keeps to itself.
    cap: u64,
    /// The page's address, where it is mapped in vfsd's address space.
    range: ReservedRange,
    /// The id memmgr names the page by.
    region: u64,
    /// vfsd's address space.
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
            crate::sessions::release_page(region, ipc_buf);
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
    /// nothing else is read from, and one page of vfsd's charge with it, for
    /// at most each disk devmgr serves, since each is read once.
    fn give_back(self, ipc_buf: *mut u64)
    {
        // SAFETY: the page at `va` was mapped by `take`, and what read it
        // (`read_block_sector`) copied from it and kept no reference.
        let unmapped = unsafe { syscall::mem_unmap(self.self_aspace, self.range.va_start(), 1) };
        let _ = syscall::cap_delete(self.cap);
        crate::sessions::release_page(self.region, ipc_buf);
        match unmapped
        {
            Ok(()) => unreserve_pages(self.range),
            // The mapping stands, so its address is not free for another; the
            // frame waits in memmgr as one a driver keeps does.
            Err(e) => std::os::seraph::log!(warn: "a GPT page was not unmapped, err={e}"),
        }
    }
}

/// One block device vfsd holds: devmgr's whole-disk cap on its driver, the
/// used partitions of its GPT, the ordinal devmgr serves it at, and where
/// its device sits. A disk
/// devmgr withdrew is kept, marked removed, so the disk indices mount
/// records carry stay valid.
pub struct Disk
{
    /// `blk_labels::MOUNT_AUTHORITY`-badged whole-disk `SEND_GRANT` on the
    /// disk's block driver, from `QUERY_DEVICE` on the `block` class. Every
    /// `REGISTER_PARTITION` for a partition of this disk goes here. 0 once
    /// the disk is removed.
    pub blk_ep: u64,
    /// Every used partition of this disk's GPT, parsed once when the disk was
    /// found; empty when its GPT could not be read or validated, and once the
    /// disk is removed, so no role lookup finds a partition of it.
    pub partitions: Vec<PartitionRecord>,
    /// The `block` class ordinal devmgr serves the disk's driver at, which
    /// [`probe`] asks about.
    pub ordinal: u64,
    /// Where the disk's device sits, the PCI function devmgr bound its driver
    /// to (`QUERY_DEVICE_LOCATION` on the `block` class), asked once when the
    /// disk is found; `None` when devmgr names none (a disk that is no PCI
    /// function) or the query failed, both logged.
    pub location: Option<PciLocation>,
    /// Whether devmgr withdrew the disk's driver: the disk is gone for the
    /// rest of the boot, and a disk inserted again is a new ordinal.
    pub removed: bool,
}

impl Disk
{
    /// Mark the disk removed: its partitions leave every role lookup and its
    /// whole-disk cap, which devmgr's withdrawal revokes, is deleted. Returns
    /// `false`, changing nothing, when it was already removed.
    pub fn remove(&mut self) -> bool
    {
        if self.removed
        {
            return false;
        }
        self.removed = true;
        self.partitions = Vec::new();
        if self.blk_ep != 0
        {
            let _ = syscall::cap_delete(self.blk_ep);
            self.blk_ep = 0;
        }
        true
    }
}

/// What devmgr says of a held disk's ordinal ([`probe`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DiskState
{
    /// devmgr serves a driver at the ordinal.
    Present,
    /// devmgr withdrew the driver at the ordinal: the disk is gone for good.
    Withdrawn,
    /// The query failed or was refused otherwise; the state is unknown.
    Unknown,
}

/// Ask devmgr about the disk it serves at `ordinal` of the `block` class
/// (`QUERY_DEVICE` on `block_class`). devmgr answers `WITHDRAWN` from the
/// moment it takes a removed or dead driver out of its class, before it
/// revokes the driver's endpoint and with it vfsd's whole-disk and
/// partition caps, so a disk the caps still reach can already read as
/// withdrawn, and one whose caps are gone always does. A served driver's
/// cap the reply carries is deleted. Logs a query that fails.
pub fn probe(block_class: u64, ordinal: u64, ipc_buf: *mut u64) -> DiskState
{
    match query_block_device(block_class, ordinal, ipc_buf)
    {
        BlockDeviceReply::Disk(cap) =>
        {
            let _ = syscall::cap_delete(cap);
            DiskState::Present
        }
        BlockDeviceReply::Withdrawn => DiskState::Withdrawn,
        BlockDeviceReply::NoCap => DiskState::Present,
        BlockDeviceReply::End(e) =>
        {
            std::os::seraph::log!(warn: "disk {ordinal}: QUERY_DEVICE failed, {e}");
            DiskState::Unknown
        }
        BlockDeviceReply::CallFailed => DiskState::Unknown,
    }
}

/// How long a disk's driver is waited for, when the disk is found, to serve reads
/// through the scratch page: to have it mapped, and to come out of a system sleep.
/// It bounds the waits of one read of the disk together; after it the disk is set
/// aside ([`UnreadDisk`]) and discovery goes on. A tuning value that bounds no
/// capacity: far above what devmgr takes when its IOMMU driver answers, and what
/// each discovery that finds a disk, or waits for one again at startup, takes at
/// most for it.
const REGION_WAIT: Duration = Duration::from_secs(5);

/// How often a disk that stays unread is logged.
const UNREAD_LOG_PERIOD: Duration = Duration::from_secs(60);

/// How a discovery treats the disks an earlier one left unread.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unread
{
    /// Look whether each can be read now, and leave the others: a runtime
    /// discovery, whose caller does not wait for another disk.
    Look,
    /// Give each [`REGION_WAIT`] again: the startup, which has nothing to do
    /// before the boot disk is read.
    Wait,
}

/// A disk whose GPT is not read yet, since its driver waits for devmgr to map the
/// scratch page, or a system sleep holds the disk. The page stays registered, so
/// the disk takes no more of its driver than one region however long that lasts.
struct UnreadDisk
{
    ordinal: u64,
    blk_ep: u64,
    location: Option<PciLocation>,
    /// Room for its partitions.
    list: PartitionList,
    scratch: Scratch,
    /// The region the scratch page is registered as, and its liveness cap.
    region: u64,
    liveness: u64,
    block_size: usize,
    blocks: u64,
    /// What is left of its driver's time to answer ([`BlockCalls`]).
    left: Duration,
    /// When it was logged last.
    logged: Option<Instant>,
}

/// What reading a disk came to.
enum Read
{
    /// The disk to hold.
    Held(Disk),
    /// Its driver serves no read yet.
    Unread(UnreadDisk),
}

impl UnreadDisk
{
    /// Read the disk's GPT once its driver serves reads into its scratch page,
    /// waiting at most `patience` for that in all, and give the page back. The
    /// driver is asked once even when `patience` is zero. A disk whose region was
    /// refused, or whose driver is gone or answered too late, is logged and held
    /// with no partitions.
    fn read(mut self, patience: Duration, ipc_buf: *mut u64) -> Read
    {
        let ordinal = self.ordinal;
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
            Ok(read) => used_entries(ordinal, self.location, read),
            Err(Mapped::Waiting) =>
            {
                self.left = calls.left();
                if self
                    .logged
                    .is_none_or(|at| at.elapsed() >= UNREAD_LOG_PERIOD)
                {
                    std::os::seraph::log!(
                        warn: "disk {ordinal}: not read yet: its driver waits for devmgr to map \
                               a page for the device, or a system sleep holds the disk"
                    );
                    self.logged = Some(Instant::now());
                }
                return Read::Unread(self);
            }
            Err(state) =>
            {
                std::os::seraph::log!(
                    warn: "disk {ordinal}: GPT parse failed: scratch region not mapped, {state:?}"
                );
                Vec::new()
            }
        };
        unregister_scratch(ordinal, &calls, self.region, self.liveness);
        self.scratch.give_back(ipc_buf);
        Read::Held(Disk {
            blk_ep: self.blk_ep,
            partitions,
            ordinal,
            location: self.location,
            removed: false,
        })
    }
}

/// What disk discovery keeps between runs: devmgr's `block` class, the
/// first ordinal not yet seen, and the disks not read yet. vfsd holds one behind a
/// lock, so one discovery runs at a time.
pub struct Discovery
{
    /// The `block` class SEND.
    block_class: u64,
    /// The first ordinal no run has seen served, or seen withdrawn.
    next_ordinal: u64,
    /// The disks seen whose GPT is not read yet.
    unread: Vec<UnreadDisk>,
    /// The disks a run found that its caller could not hold
    /// ([`Discovery::put_back`]).
    unheld: Vec<Disk>,
    /// memmgr's service SEND, for each new disk's scratch page.
    memmgr_ep: u64,
    /// vfsd's address space, which a scratch page is mapped into.
    self_aspace: u64,
}

impl Discovery
{
    /// Discovery from ordinal 0, with each disk's scratch page taken from
    /// memmgr (`memmgr_ep`) and mapped into `self_aspace`.
    pub fn new(block_class: u64, memmgr_ep: u64, self_aspace: u64) -> Self
    {
        Self {
            block_class,
            next_ordinal: 0,
            unread: Vec::new(),
            unheld: Vec::new(),
            memmgr_ep,
            self_aspace,
        }
    }

    /// Query devmgr for each block driver from the first ordinal not yet
    /// seen and parse each new disk's GPT; the disks found.
    ///
    /// The disks an earlier run left unread come first, treated as `unread`
    /// says. A new disk whose driver still waits for devmgr after
    /// [`REGION_WAIT`] is logged and left unread for the next run, and the ordinals
    /// after it are queried all the same.
    ///
    /// Sends `QUERY_DEVICE` at instance ordinals `next_ordinal`, ... and stops
    /// at the first reply that is neither `SUCCESS` nor `WITHDRAWN` (devmgr's
    /// reply past the last driver) or the first failed call; the next run
    /// starts at that ordinal, so a disk devmgr serves later, a disk inserted
    /// again among them, is found then. A `WITHDRAWN` ordinal, a driver
    /// devmgr served and withdrew, is skipped: devmgr keeps the ordinals after
    /// it, so no live disk is missed. The ordinal counts drivers in the order
    /// devmgr served them and is not stable across boots, so it carries no
    /// meaning beyond this boot's log lines and [`probe`]; no role
    /// resolution reads it (`resolve_role` in main.rs). A
    /// disk whose GPT cannot be parsed is held with no partitions. An
    /// allocation failure for the list or the scratch page stops the run with
    /// a log, keeping the disks found before it; the next run starts at the
    /// disk it dropped.
    pub fn discover(&mut self, unread: Unread, ipc_buf: *mut u64) -> Vec<Disk>
    {
        let mut disks = core::mem::take(&mut self.unheld);
        self.read_unread(unread, &mut disks, ipc_buf);
        loop
        {
            let ordinal = self.next_ordinal;
            match query_block_device(self.block_class, ordinal, ipc_buf)
            {
                BlockDeviceReply::End(e) =>
                {
                    std::os::seraph::log!(debug: "disk {ordinal}: QUERY_DEVICE failed, {e}");
                    break;
                }
                BlockDeviceReply::CallFailed => break,
                BlockDeviceReply::Withdrawn =>
                {
                    std::os::seraph::log!(warn: "disk {ordinal}: driver withdrawn");
                }
                BlockDeviceReply::NoCap =>
                {
                    std::os::seraph::log!(
                        warn: "disk {ordinal}: QUERY_DEVICE failed, {}",
                        ClassCallError::NoCap
                    );
                }
                BlockDeviceReply::Disk(blk_ep) =>
                {
                    // All the memory the disk takes, before it is read: a
                    // disk is held with its whole partition list or read
                    // again by the next run, never held with part of it.
                    let list = if disks.try_reserve(1).is_ok() && self.unread.try_reserve(1).is_ok()
                    {
                        PartitionList::reserve()
                    }
                    else
                    {
                        None
                    };
                    let taken = list.and_then(|list| {
                        Some((
                            list,
                            Scratch::take(self.memmgr_ep, self.self_aspace, ipc_buf)?,
                        ))
                    });
                    let Some((list, scratch)) = taken
                    else
                    {
                        std::os::seraph::log!(warn: "disk {ordinal}: no memory to hold it");
                        let _ = syscall::cap_delete(blk_ep);
                        break;
                    };
                    match self.read_disk(ordinal, blk_ep, list, scratch, ipc_buf)
                    {
                        Read::Held(disk) => disks.push(disk),
                        Read::Unread(disk) => self.unread.push(disk),
                    }
                }
            }
            let Some(next) = ordinal.checked_add(1)
            else
            {
                break;
            };
            self.next_ordinal = next;
        }
        // Every runtime role lookup runs a discovery, which usually finds
        // none, so only a discovery that found a disk logs at info.
        if disks.is_empty()
        {
            std::os::seraph::log!(debug: "disks found: 0");
        }
        else
        {
            std::os::seraph::log!("disks found: {}", disks.len());
        }
        disks
    }

    /// Try the disks left unread again, as `unread` says, moving each one read to
    /// `disks`. With no memory for them there they stay for the next run.
    fn read_unread(&mut self, unread: Unread, disks: &mut Vec<Disk>, ipc_buf: *mut u64)
    {
        let patience = match unread
        {
            Unread::Look => Duration::ZERO,
            Unread::Wait => REGION_WAIT,
        };
        if disks.try_reserve(self.unread.len()).is_err()
        {
            std::os::seraph::log!(warn: "no memory to hold {} unread disks", self.unread.len());
            return;
        }
        // Each is taken from the front and, still unread, put at the back, whose
        // room it had.
        for _ in 0..self.unread.len()
        {
            match self.unread.remove(0).read(patience, ipc_buf)
            {
                Read::Held(disk) => disks.push(disk),
                Read::Unread(disk) => self.unread.push(disk),
            }
        }
    }

    /// Whether a disk not read yet may be the boot disk that the firmware
    /// reported at `location` ([`roles::is_candidate`]).
    pub fn may_hold_boot_disk(&self, location: Option<&PciLocation>) -> bool
    {
        self.unread
            .iter()
            .any(|disk| roles::is_candidate(location, disk.location.as_ref()))
    }

    /// Give back the disks a run found, which the caller could not hold; the next
    /// run finds them again.
    pub fn put_back(&mut self, disks: Vec<Disk>)
    {
        self.unheld = disks;
    }

    /// Find where the device of the disk devmgr serves at `ordinal` through
    /// `blk_ep` sits, and read its GPT into `list` through `scratch`, which is
    /// given back unless the disk stays unread. The page is registered as a
    /// region on `blk_ep` for the GPT reads alone. A disk whose geometry
    /// cannot be read, or whose driver refuses the registration, is logged and
    /// held with no partitions, as is one whose driver did not answer in time:
    /// its requests are one [`BlockCalls`] wait.
    fn read_disk(
        &self,
        ordinal: u64,
        blk_ep: u64,
        list: PartitionList,
        scratch: Scratch,
        ipc_buf: *mut u64,
    ) -> Read
    {
        std::os::seraph::log!(debug: "disk {ordinal}: block device endpoint acquired");
        let location = locate_disk(self.block_class, ordinal, ipc_buf);
        if let Some(at) = location
        {
            std::os::seraph::log!(
                "disk {ordinal}: at PCI {:04x}:{:02x}:{:02x}.{}",
                at.segment,
                at.bus,
                at.device,
                at.function
            );
        }
        let calls = BlockCalls::new(ipc_buf);
        let geometry = query_geometry(ordinal, &calls, blk_ep);
        if geometry.is_none()
        {
            std::os::seraph::log!(
                warn: "disk {ordinal}: GPT parse failed: no supported block geometry"
            );
        }
        let registered = geometry.and_then(|geometry| {
            let caps = register_scratch(ordinal, &calls, blk_ep, scratch.cap);
            if caps.is_none()
            {
                std::os::seraph::log!(warn: "disk {ordinal}: GPT parse failed: no scratch region");
            }
            Some((geometry, caps?))
        });
        let Some(((block_size, blocks), (region, liveness))) = registered
        else
        {
            scratch.give_back(ipc_buf);
            return Read::Held(Disk {
                blk_ep,
                partitions: Vec::new(),
                ordinal,
                location,
                removed: false,
            });
        };
        let disk = UnreadDisk {
            ordinal,
            blk_ep,
            location,
            list,
            scratch,
            region,
            liveness,
            block_size,
            blocks,
            left: calls.left(),
            logged: None,
        };
        disk.read(REGION_WAIT, ipc_buf)
    }
}

/// Where devmgr says the device of the disk it serves at `ordinal` sits
/// (`QUERY_DEVICE_LOCATION` on `block_class`); `None`, logged, when it is
/// no PCI function or the query fails.
fn locate_disk(block_class: u64, ordinal: u64, ipc_buf: *mut u64) -> Option<PciLocation>
{
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::query_device_location(block_class, ordinal, ipc_buf) }
    {
        Ok(at) => Some(at),
        Err(ClassCallError::Refused(devmgr_errors::NO_LOCATION)) =>
        {
            std::os::seraph::log!("disk {ordinal}: on no PCI function");
            None
        }
        Err(e) =>
        {
            std::os::seraph::log!(warn: "disk {ordinal}: QUERY_DEVICE_LOCATION failed, {e}");
            None
        }
    }
}

/// The outcome of one `QUERY_DEVICE` on the `block` class.
enum BlockDeviceReply
{
    /// A reply other than `SUCCESS` or `WITHDRAWN`, as
    /// [`ClassCallError::Refused`] with its label: past the last driver, or
    /// devmgr's refusal at a live ordinal (a failed badge derivation, an
    /// unauthorized caller). Discovery ends.
    End(ClassCallError),
    /// `WITHDRAWN`: the driver at this ordinal died after devmgr served it;
    /// discovery continues at the next ordinal.
    Withdrawn,
    /// A failed call (logged where it fails): discovery ends.
    CallFailed,
    /// A `SUCCESS` reply that carried no cap.
    NoCap,
    /// The whole-disk cap on the driver at this ordinal.
    Disk(u64),
}

/// `QUERY_DEVICE` on `block_class` at instance ordinal `ordinal`.
fn query_block_device(block_class: u64, ordinal: u64, ipc_buf: *mut u64) -> BlockDeviceReply
{
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::query_device(block_class, ordinal, ipc_buf) }
    {
        Ok(cap) => BlockDeviceReply::Disk(cap),
        Err(ClassCallError::Refused(devmgr_errors::WITHDRAWN)) => BlockDeviceReply::Withdrawn,
        Err(e @ ClassCallError::Refused(_)) => BlockDeviceReply::End(e),
        Err(ClassCallError::NoCap) => BlockDeviceReply::NoCap,
        Err(e @ ClassCallError::Call(_)) =>
        {
            std::os::seraph::log!(warn: "disk {ordinal}: QUERY_DEVICE failed, {e}");
            BlockDeviceReply::CallFailed
        }
    }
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
fn query_geometry(ordinal: u64, calls: &BlockCalls, blk_ep: u64) -> Option<(usize, u64)>
{
    let msg = IpcMessage::new(blk_labels::BLK_GET_GEOMETRY);
    let ([size, blocks], []) = match calls.call(blk_ep, &msg)
    {
        Ok(geometry) => geometry,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "disk {ordinal}: BLK_GET_GEOMETRY failed, {e}");
            return None;
        }
    };
    let size = usize::try_from(size).ok()?;
    gpt::is_block_size(size).then_some((size, blocks))
}

/// Register the scratch page, Memory cap `scratch_cap`, as a region on disk
/// `ordinal`'s whole-disk cap `blk_ep` (`BLK_REGISTER_REGION`, the device
/// reading and writing it), lending the driver a derivation of the cap: the
/// region cap and the liveness cap. vfsd keeps `scratch_cap` itself. `None`,
/// logged, when the derivation failed or the driver gave no region; it may
/// hold the derivation all the same.
fn register_scratch(
    ordinal: u64,
    calls: &BlockCalls,
    blk_ep: u64,
    scratch_cap: u64,
) -> Option<(u64, u64)>
{
    let Ok(lent) = syscall::cap_derive(scratch_cap, syscall::RIGHTS_MEM_MAP_RW)
    else
    {
        std::os::seraph::log!(warn: "disk {ordinal}: scratch page derivation failed");
        return None;
    };
    let msg = IpcMessage::builder(blk_labels::BLK_REGISTER_REGION)
        .word(0, blk_labels::REGION_DEVICE_READS_WRITES)
        .cap(lent)
        .build();
    let registered = calls.call(blk_ep, &msg);
    // A failed call moves no cap unless the driver had received it, and an
    // answered one moved the derivation unless the kernel refused the
    // transfer, which leaves it vfsd's (docs/ipc-design.md § Message Format).
    // A moved derivation's handle is stale, so its delete fails closed; the
    // driver keeps or deletes what it received.
    let _ = syscall::cap_delete(lent);
    registered
        .map(|([], [region, liveness])| (region, liveness))
        .inspect_err(|e| {
            std::os::seraph::log!(warn: "disk {ordinal}: BLK_REGISTER_REGION failed, {e}");
        })
        .ok()
}

/// Unregister the scratch page's region (`BLK_UNREGISTER_REGION` on its
/// region cap `region`) and delete that cap and `liveness`: when the call
/// fails, logged, the deletion of the liveness cap ends
/// the region as the client's lease end does
/// (shared/blk-server/README.md § Label 6). The driver answers before the
/// device's access has ended, and vfsd does not wait for that end, nor does the
/// answer decide anything: the page goes back to memmgr either way, which grants it
/// to no one while the device may reach it ([`Scratch::give_back`]).
fn unregister_scratch(ordinal: u64, calls: &BlockCalls, region: u64, liveness: u64)
{
    let msg = IpcMessage::new(blk_labels::BLK_UNREGISTER_REGION);
    if let Err(e) = calls.call::<0, 0>(region, &msg)
    {
        std::os::seraph::log!(warn: "disk {ordinal}: BLK_UNREGISTER_REGION failed, {e}");
    }
    let _ = syscall::cap_delete(region);
    let _ = syscall::cap_delete(liveness);
}

/// Read one logical block, `buf.len()` bytes, at whole-disk LBA `lba` into
/// the scratch page through its region cap `region` (`BLK_READ_REGION`), and
/// copy it from there into `buf`. The device may write the region at any time
/// during the registration, so vfsd parses only this copy (single fetch,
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
    // meanwhile; vfsd stores nothing there and reads it only here.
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

/// Every used partition entry of what the GPT read of disk `ordinal`, at
/// `location`, found, in on-disk order, logged: the primary GPT's, or the
/// backup's when the primary fails its checks ([`gpt::read_gpt`], UEFI 2.10
/// § 5.3.2); none, logged, when neither copy verified. The list holds every used
/// entry of the header's `num_parts` array, at most [`gpt::MAX_PARTITIONS`]: a
/// copy whose array holds more, or in which a partition leaves the usable range
/// or overlaps another, is refused as a corrupt one is.
fn used_entries(
    ordinal: u64,
    location: Option<PciLocation>,
    read: Result<DiskGpt, [GptFault; 2]>,
) -> Vec<PartitionRecord>
{
    let gpt = match read
    {
        Ok(gpt) => gpt,
        Err([primary, backup]) =>
        {
            std::os::seraph::log!(
                warn: "disk {ordinal}: GPT parse failed: primary {primary}; backup {backup}, location={}",
                crate::Where(location)
            );
            return Vec::new();
        }
    };
    if let (GptCopy::Backup, Some(fault)) = (gpt.copy, gpt.primary_fault)
    {
        std::os::seraph::log!(
            warn: "disk {ordinal}: GPT: primary invalid, {fault}"
        );
    }
    for entry in &gpt.entries
    {
        std::os::seraph::log!(
            debug: "disk {ordinal}: GPT: partition first_block={} blocks={}",
            entry.first_lba,
            entry.length_lba
        );
    }
    std::os::seraph::log!(
        "disk {ordinal}: GPT read, partitions={} entries={}",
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
