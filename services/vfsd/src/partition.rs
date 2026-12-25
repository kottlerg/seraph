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
//! Block reads use [`BLK_READ_REGION`](ipc::blk_labels::BLK_READ_REGION): one
//! scratch page (allocated by [`Discovery::new`] at startup) is registered as
//! a region on each disk's whole-disk cap before its GPT is read and
//! unregistered after (`BLK_REGISTER_REGION`, `BLK_UNREGISTER_REGION`), so a
//! disk's driver reaches the page only during that disk's reads. Each block
//! lands at offset 0 of the scratch page; vfsd copies one logical block from
//! there into a stack buffer and parses only the copy. The logical
//! block size, the unit of every GPT LBA, and the device's length, whose last
//! LBA holds the backup GPT header, come from the driver's
//! [`BLK_GET_GEOMETRY`](ipc::blk_labels::BLK_GET_GEOMETRY) before the header
//! is read.

use std::os::seraph::reserve_pages;

use gpt::{GptCopy, GptEntry, ScanStop, read_gpt};
use ipc::devmgr_labels::PciLocation;
use ipc::{
    ClassCallError, IpcMessage, blk_errors, blk_labels, devmgr_errors, memmgr_errors, memmgr_labels,
};
use syscall_abi::MAP_WRITABLE;

/// Byte offset in the scratch page's region where each GPT block read lands
/// (`BLK_READ_REGION`'s `data[3]`).
const SECTOR_OFFSET_IN_MEMORY: u64 = 0;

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
    /// Every used GPT entry of this disk, parsed once when the disk was
    /// found; empty when its GPT could not be read or validated, and once the
    /// disk is removed, so no role lookup finds a partition of it.
    pub partitions: Vec<GptEntry>,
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

/// What disk discovery keeps between runs: devmgr's `block` class, the
/// first ordinal not yet seen, and the scratch page GPT reads land in. vfsd
/// holds one behind a lock, so one discovery runs at a time.
pub struct Discovery
{
    /// The `block` class SEND.
    block_class: u64,
    /// The first ordinal no run has seen served, or seen withdrawn.
    next_ordinal: u64,
    /// The scratch page's Memory cap, which vfsd keeps: each disk's driver
    /// holds a derivation of it only while that disk's GPT is read
    /// ([`parse_gpt`]).
    scratch_cap: u64,
    /// Where the scratch page is mapped.
    scratch_va: u64,
}

impl Discovery
{
    /// Discovery from ordinal 0, with a scratch page from memmgr
    /// (`memmgr_ep`, mapped into `self_aspace`). `None` when the page cannot
    /// be had.
    pub fn new(
        block_class: u64,
        memmgr_ep: u64,
        self_aspace: u64,
        ipc_buf: *mut u64,
    ) -> Option<Self>
    {
        let (scratch_cap, scratch_va) = alloc_scratch(memmgr_ep, self_aspace, ipc_buf)?;
        Some(Self {
            block_class,
            next_ordinal: 0,
            scratch_cap,
            scratch_va,
        })
    }

    /// Query devmgr for each block driver from the first ordinal not yet
    /// seen and parse each new disk's GPT; the disks found, in ordinal order.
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
    /// allocation failure for the list stops the run with a log, keeping the
    /// disks found before it; the next run starts at the disk it dropped.
    pub fn discover(&mut self, ipc_buf: *mut u64) -> Vec<Disk>
    {
        let mut disks = Vec::new();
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
                    if disks.try_reserve(1).is_err()
                    {
                        std::os::seraph::log!(warn: "disk {ordinal}: no memory for the disk list");
                        let _ = syscall::cap_delete(blk_ep);
                        break;
                    }
                    disks.push(self.read_disk(ordinal, blk_ep, ipc_buf));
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

    /// Make the next run start at `ordinal` again, when it is below the
    /// next unseen one: the caller could not keep the disks a run found from
    /// `ordinal` on, and deleted their caps.
    pub fn rewind(&mut self, ordinal: u64)
    {
        self.next_ordinal = self.next_ordinal.min(ordinal);
    }

    /// The disk devmgr serves at `ordinal` through `blk_ep`, with where its
    /// device sits and its GPT parsed.
    fn read_disk(&mut self, ordinal: u64, blk_ep: u64, ipc_buf: *mut u64) -> Disk
    {
        std::os::seraph::log!(debug: "disk {ordinal}: block device endpoint acquired");
        let location = locate_disk(self.block_class, ordinal, ipc_buf);
        let partitions = parse_gpt(ordinal, blk_ep, ipc_buf, self.scratch_cap, self.scratch_va);
        let disk = Disk {
            blk_ep,
            partitions,
            ordinal,
            location,
            removed: false,
        };
        if let Some(at) = disk.location
        {
            std::os::seraph::log!(
                "disk {ordinal}: at PCI {:04x}:{:02x}:{:02x}.{}",
                at.segment,
                at.bus,
                at.device,
                at.function
            );
        }
        disk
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
    /// unauthorized caller, a label-version mismatch). Discovery ends.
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

/// Allocate one scratch Memory cap from memmgr, reserve a 1-page VA window,
/// and map the memory cap into vfsd's AS at that VA.
///
/// Returns `(cap_slot, scratch_va)`. vfsd never frees either: the
/// `ReservedRange` has no Drop and the memory cap is intentionally not
/// released. No driver is given the cap itself, only a derivation for one
/// disk's GPT reads ([`parse_gpt`]).
fn alloc_scratch(memmgr_ep: u64, self_aspace: u64, ipc_buf: *mut u64) -> Option<(u64, u64)>
{
    let scratch_va = {
        let range = reserve_pages(1).ok()?;
        range.va_start()
    };
    let cap = request_one_page(memmgr_ep, ipc_buf)?;
    // SAFETY: scratch_va is a fresh page reservation from the per-process
    // arena, owned here for the process's lifetime: VA no Rust object or IPC
    // page occupies.
    unsafe { std::os::seraph::mem_map_funded(cap, self_aspace, scratch_va, 0, 1, MAP_WRITABLE) }
        .ok()?;
    Some((cap, scratch_va))
}

/// Acquire one single-page Memory cap from memmgr.
fn request_one_page(memmgr_ep: u64, ipc_buf: *mut u64) -> Option<u64>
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
    if reply.word(0) != 1
    {
        return None;
    }
    reply.caps().first().copied()
}

/// The device's logical block size and its length in those blocks, from
/// `BLK_GET_GEOMETRY` on the whole-disk cap, or `None` when the driver
/// refuses or replies a size the GPT parser does not take.
fn query_geometry(blk_ep: u64, ipc_buf: *mut u64) -> Option<(usize, u64)>
{
    let msg = IpcMessage::builder(blk_labels::BLK_GET_GEOMETRY)
        .word(0, u64::from(ipc::BLK_LABELS_VERSION))
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(blk_ep, &msg, ipc_buf) }.ok()?;
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    if reply.label != blk_errors::SUCCESS
    {
        return None;
    }
    let size = usize::try_from(reply.word(0)).ok()?;
    gpt::is_block_size(size).then_some((size, reply.word(1)))
}

/// Register the scratch page, Memory cap `scratch_cap`, as a region on disk
/// `ordinal`'s whole-disk cap `blk_ep` (`BLK_REGISTER_REGION`, the device
/// reading and writing it), lending the driver a derivation of the cap: the
/// region cap and the liveness cap, or `None`, logged, when the derivation,
/// the call or the registration fails. vfsd keeps `scratch_cap` itself.
fn register_scratch(
    ordinal: u64,
    blk_ep: u64,
    scratch_cap: u64,
    ipc_buf: *mut u64,
) -> Option<(u64, u64)>
{
    let Ok(lent) = syscall::cap_derive(scratch_cap, syscall::RIGHTS_MEM_MAP_RW)
    else
    {
        std::os::seraph::log!(warn: "disk {ordinal}: scratch page derivation failed");
        return None;
    };
    let msg = IpcMessage::builder(blk_labels::BLK_REGISTER_REGION)
        .word(0, u64::from(ipc::BLK_LABELS_VERSION))
        .word(1, blk_labels::REGION_DEVICE_READS_WRITES)
        .cap(lent)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(blk_ep, &msg, ipc_buf) };
    // A failed call moves no cap, and an answered one moved the derivation
    // unless the kernel refused the transfer, which leaves it vfsd's
    // (docs/ipc-design.md § Message Format). A moved derivation's handle is
    // stale, so its delete fails closed; the driver keeps or deletes what it
    // received.
    let _ = syscall::cap_delete(lent);
    let Ok(reply) = reply
    else
    {
        std::os::seraph::log!(warn: "disk {ordinal}: BLK_REGISTER_REGION ipc_call failed");
        return None;
    };
    match (reply.label, reply.caps())
    {
        (blk_errors::SUCCESS, &[region, liveness]) => Some((region, liveness)),
        (label, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            std::os::seraph::log!(
                warn: "disk {ordinal}: BLK_REGISTER_REGION refused, label={label:#x}"
            );
            None
        }
    }
}

/// Unregister the scratch page's region (`BLK_UNREGISTER_REGION` on its
/// region cap `region`), which revokes `region` and `liveness`, and delete
/// both: when the call fails, the deletion of the liveness cap ends the
/// region as the client's lease end does
/// (services/drivers/virtio/blk/README.md § Label 6).
fn unregister_scratch(ordinal: u64, region: u64, liveness: u64, ipc_buf: *mut u64)
{
    let msg = IpcMessage::builder(blk_labels::BLK_UNREGISTER_REGION)
        .word(0, u64::from(ipc::BLK_LABELS_VERSION))
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::ipc_call(region, &msg, ipc_buf) }
    {
        Ok(reply) if reply.label == blk_errors::SUCCESS =>
        {}
        Ok(reply) =>
        {
            std::os::seraph::log!(
                warn: "disk {ordinal}: BLK_UNREGISTER_REGION refused, label={:#x}",
                reply.label
            );
        }
        Err(e) =>
        {
            std::os::seraph::log!(
                warn: "disk {ordinal}: BLK_UNREGISTER_REGION ipc_call failed, err={e}"
            );
        }
    }
    let _ = syscall::cap_delete(region);
    let _ = syscall::cap_delete(liveness);
}

/// Read one logical block, `buf.len()` bytes, at whole-disk LBA `lba` into
/// the scratch page through its region cap `region` (`BLK_READ_REGION`), and
/// copy it from there into `buf`. The device may write the region at any time
/// during the registration, so vfsd parses only this copy (single fetch,
/// docs/storage.md § fs ↔ block IPC Contract).
fn read_block_sector(
    region: u64,
    lba: u64,
    buf: &mut [u8],
    scratch_va: u64,
    ipc_buf: *mut u64,
) -> bool
{
    let msg = IpcMessage::builder(blk_labels::BLK_READ_REGION)
        .word(0, u64::from(ipc::BLK_LABELS_VERSION))
        .word(1, lba)
        .word(2, 1)
        .word(3, SECTOR_OFFSET_IN_MEMORY)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let Ok(reply) = (unsafe { ipc::ipc_call(region, &msg, ipc_buf) })
    else
    {
        return false;
    };
    if reply.label != blk_errors::SUCCESS
    {
        return false;
    }
    // SAFETY: scratch_va is a single-page mapping vfsd keeps, and the block, at
    // most MAX_BLOCK_SIZE (one page), lies in it from offset
    // SECTOR_OFFSET_IN_MEMORY. The device and its driver may write it
    // meanwhile; vfsd stores nothing there and reads it only here.
    let block = unsafe {
        shmem::PeerMemory::new(
            (scratch_va + SECTOR_OFFSET_IN_MEMORY) as *const u8,
            buf.len(),
        )
    };
    block.read(0, buf).is_ok()
}

/// Read the GPT of disk `ordinal` (the ordinal only labels the log lines)
/// and return every used partition entry, in on-disk order: the primary
/// GPT's, or the backup's when the primary fails its checks
/// ([`gpt::read_gpt`], UEFI 2.10 § 5.3.2). The list holds every used entry of
/// the header's `num_parts` array, at most [`gpt::MAX_PARTITIONS`]: a copy
/// whose array holds more is refused as a corrupt one is. A list that runs out
/// of memory is logged and returns the partitions before it. A disk whose
/// geometry cannot be read, or neither of whose GPT copies verifies, is
/// logged and has no partitions.
///
/// `scratch_cap` and `scratch_va` describe the single-page Memory cap
/// [`alloc_scratch`] allocated. It is registered as a region on `blk_ep` for
/// the GPT reads alone and unregistered after them, so the device reaches it
/// only during this disk's discovery; a disk whose driver refuses the
/// registration is logged and has no partitions.
fn parse_gpt(
    ordinal: u64,
    blk_ep: u64,
    ipc_buf: *mut u64,
    scratch_cap: u64,
    scratch_va: u64,
) -> Vec<GptEntry>
{
    let Some((block_size, blocks)) = query_geometry(blk_ep, ipc_buf)
    else
    {
        std::os::seraph::log!(
            warn: "disk {ordinal}: GPT parse failed: no supported block geometry"
        );
        return Vec::new();
    };
    let Some((region, liveness)) = register_scratch(ordinal, blk_ep, scratch_cap, ipc_buf)
    else
    {
        std::os::seraph::log!(warn: "disk {ordinal}: GPT parse failed: no scratch region");
        return Vec::new();
    };
    let read = read_gpt(block_size, blocks, |lba, block| {
        read_block_sector(region, lba, block, scratch_va, ipc_buf)
    });
    unregister_scratch(ordinal, region, liveness, ipc_buf);
    let gpt = match read
    {
        Ok(gpt) => gpt,
        Err([primary, backup]) =>
        {
            std::os::seraph::log!(
                warn: "disk {ordinal}: GPT parse failed: primary {primary}; backup {backup}"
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
    for entry in &gpt.scan.entries
    {
        std::os::seraph::log!(
            debug: "disk {ordinal}: GPT: partition first_block={} blocks={}",
            entry.first_lba,
            entry.length_lba
        );
    }
    if gpt.scan.stop == Some(ScanStop::OutOfMemory)
    {
        std::os::seraph::log!(warn: "disk {ordinal}: GPT: no memory for the partition list");
    }
    std::os::seraph::log!(
        "disk {ordinal}: GPT read, partitions={} entries={}",
        gpt.scan.entries.len(),
        gpt.header.num_parts
    );
    gpt.scan.entries
}
