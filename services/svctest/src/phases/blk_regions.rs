// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/blk_regions.rs

//! virtio-blk's registered DMA regions, against the driver of the first live
//! block device (`shared/blk-server/README.md` § Label 6 to § Label 13).
//!
//! svctest holds that device's whole-disk cap through its `devmgr.class.block`
//! seed and registers a scratch partition in the gap between the GPT's entry
//! array and the first partition ([`SCRATCH_BASE`] to [`SCRATCH_END`]),
//! whose blocks it reads first and writes back before it unregisters its
//! regions. On that partition:
//!
//! - the driver's request gate refuses, on the partition cap, on a region cap
//!   and on the grant cap, an unknown label, a request on a cap of another kind,
//!   `REGISTER_PARTITION` without the mount right, and a data word or a
//!   capability too many or too few ([`gate_refusals`]);
//! - a pattern written from one page of a region reads back into another page
//!   of it;
//! - a run past the region's end, an offset that is not a multiple of the
//!   block size, and a read into a region the device only reads are refused
//!   `INVALID_MEMORY_CAP`, and a run past the partition's end `OUT_OF_BOUNDS`;
//! - a write with `WRITE_FUA` reads back, `BLK_FLUSH` is served, and a write with
//!   an unknown flag is refused and writes nothing ([`durable_writes`]);
//! - a grant registered read-only serves reads, and refuses a write, a durable
//!   one and a flush, beside a read-write grant of the same blocks that serves
//!   all three; once it is retired a flush on its cap is refused `OUT_OF_BOUNDS`
//!   until the cap is revoked ([`read_only_grant`]);
//! - `BLK_GET_DISK` names the driver's one disk and refuses a second, and the gate
//!   refuses a `REGISTER_PARTITION` with no access word ([`disks_of_the_driver`]);
//! - a region cap names its own region alone: each region's write takes that
//!   region's contents to disk, and each region's read lands in that region;
//! - a fifth region on the partition is refused `REGION_LIMIT`;
//! - one disk's regions are bounded by its live grants, each holding at most
//!   `MAX_REGIONS_PER_PARTITION`, and by devmgr's `MAX_MAPPINGS_PER_DEVICE`:
//!   [`MANY_GRANTS`] grants of the scratch range each register
//!   `MAX_REGIONS_PER_PARTITION` regions, a read moves through the last, and
//!   each grant's retire ends its regions;
//! - after `BLK_UNREGISTER_REGION` no request on the region cap is served, the
//!   region's liveness Notification says that the device's access was withdrawn,
//!   and the region cap is revoked, while another region still transfers;
//! - a child that registers a region of its own grant and is killed ends the
//!   registration with no request of anyone's: svctest's copy of the child's
//!   region cap is revoked, and the child's pages leave memmgr's deferred
//!   list;
//! - a transfer on a region whose registered Memory cap its client revoked is
//!   refused `OUT_OF_BOUNDS` and ends the region;
//! - a region whose client revokes the cap it lent and releases its grant
//!   keeps its pages on memmgr's deferred list until the region's next
//!   transfer ends it, and they leave the list then;
//! - no retype carves a registered region's pages, with svctest's own view of
//!   them unmapped, until the region is unregistered and the device's access
//!   withdrawn, and a registration of a region holding a kernel object is refused
//!   `DEVICE_FAULT` on its liveness Notification;
//! - while devmgr answers neither a `DMA_MAP` nor a `DMA_UNMAP` of one client's
//!   region, the driver serves every other client, says that the region waits, and
//!   serves nothing on one that ended ([`devmgr_held`]);
//! - with [`BACKLOG_READS`] reads of one grant queued, a write through another
//!   grant and a retire on the service endpoint, queued behind them, are served
//!   after a few of them, not after all ([`backlog_of_one_grant`]);
//! - `BLK_RETIRE_PARTITION` on the grant cap ends every region of the grant
//!   and every cap its holder has on the partition, a registration a thread
//!   sends in a loop on a derivation of the partition cap while the retire
//!   runs included: none is served after it. A second retire is refused
//!   `OUT_OF_BOUNDS`. The range registered again is a new grant, which
//!   registers a region, and the phase retires it at its end.
//!
//! `blk_grant_copies_end_apart`: a client derives [`TREE`] caps from its
//! partition cap, and the retire of its grant is answered while most of them
//! still stand, so their end keeps no thread below the driver's level from the CPU
//! (`unmount::assert_copies_end_apart`). Every one ends after it.

use std::cell::RefCell;
use std::os::seraph::{current_ipc_buf, startup_info};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use ipc::blk_location::SubLocation;
use ipc::blk_region::{self, Mapped, Seen, Withdrawal};
use ipc::{IpcMessage, blk_errors, blk_labels};
use syscall_abi::{CAP_INFO_THREAD_UPCALL, THREAD_UPCALL_IN_CALL};

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::phases::progress::Progress;
use crate::phases::unmount::{TREE, assert_copies_end_apart, derive_many, fund_copies};
use crate::runner::Phase;
use crate::suspend::Suspended;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "blk_regions",
            run: blk_regions_phase,
        },
        Phase {
            name: "blk_grant_copies_end_apart",
            run: grant_copies_end_apart_phase,
        },
    ]
}

/// Byte offset on the disk of the scratch partition: past the GPT's entry
/// array, which ends by 17 KiB on a 512-byte disk and 24 KiB on a 4096-byte
/// one.
const SCRATCH_BASE: u64 = 512 * 1024;

/// Byte offset on the disk where the scratch partition ends: the first
/// partition's start (`xtask/src/disk.rs`).
const SCRATCH_END: u64 = 1024 * 1024;

/// Pages of each region svctest registers.
const REGION_PAGES: u32 = 2;

/// virtio-blk's bound on the regions registered on one partition at once
/// (`MAX_REGIONS_PER_PARTITION`, docs/limits.md).
const MAX_REGIONS_PER_PARTITION: usize = 4;

/// Role token for [`region_child_main`].
const REGION_CHILD_ROLE: &str = "blk-region-child";

/// Label of the call a `blk-region-child` makes on its namespace cap, which
/// carries SEND only, to fetch its caps.
const CHILD_FETCH_LABEL: u64 = 0x6272_6731;

/// Label of the call a `blk-region-child` makes on the fetched hand-off SEND,
/// carrying a copy of its region cap.
const CHILD_HAND_LABEL: u64 = 0x6272_6732;

/// Badge of the hand-off SEND (with GRANT) a `blk-region-child` fetches.
const CHILD_HAND_BADGE: u64 = 0x5B01;

/// Badge of the SEND that stops [`serve_region_child`].
const CHILD_STOP_BADGE: u64 = 0x5B02;

/// Grants of the scratch range [`many_regions`] registers, each holding
/// [`MAX_REGIONS_PER_PARTITION`] regions: 80 regions, beside the regions the
/// mounted filesystems and swapd hold on the same disk.
const MANY_GRANTS: usize = 20;

/// Reads of one grant [`backlog_of_one_grant`] queues, each on a thread.
const BACKLOG_READS: usize = 16;

/// The process name of a virtio-blk driver: its install path, which devmgr
/// creates it with as its `argv[0]`.
const DRIVER_NAME: &[u8] = b"/system/services/drivers/virtio-blk";

/// Copies of region b's cap that must go with its registration.
const REGION_CAP_COPIES: usize = 64;

/// How long svctest waits for the driver to signal a region's result or its end,
/// and to revoke an ended region's caps, with no step of the wait seen
/// ([`Progress`]). A test wait bound.
const REVOKE_STALL: Duration = Duration::from_secs(60);

/// How often svctest looks for a cap the driver is to revoke.
const REVOKE_POLL: Duration = Duration::from_millis(1);

/// How long svctest waits for a thread, its own or the driver's DMA thread, to
/// run as far as one operation of its own: one step. A test wait bound.
const THREAD_WAIT: Duration = Duration::from_secs(60);

/// Child-mode dispatch for the argv token this module owns. A
/// `blk-region-child` parks until its spawner kills it; on a miss control
/// returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == REGION_CHILD_ROLE
    {
        region_child_main();
    }
}

/// The page size, in bytes, as a `usize`.
fn page() -> usize
{
    usize::try_from(syscall_abi::PAGE_SIZE).expect("blk_regions: the page size fits a usize")
}

/// `ipc_call` on `cap` from this thread; panics naming `what` when the call
/// itself fails.
fn call(cap: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(cap, msg, current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("blk_regions: {what}: ipc_call failed ({e})"))
}

/// `BLK_GET_GEOMETRY` on `cap`: the logical block size and the caller's
/// length in blocks.
fn geometry(cap: u64, what: &str) -> (u64, u64)
{
    let msg = IpcMessage::new(blk_labels::BLK_GET_GEOMETRY);
    let reply = call(cap, &msg, what);
    assert_eq!(
        reply.label,
        blk_errors::SUCCESS,
        "blk_regions: {what}: BLK_GET_GEOMETRY status"
    );
    (reply.word(0), reply.word(1))
}

/// Whether `cap` names no capability in svctest's `CSpace`.
fn gone(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_err()
}

/// Wait until each of `caps` names no capability in svctest's `CSpace`: the
/// driver answers a request that ends a region or a grant before its reaper
/// thread has revoked the caps of it.
fn await_gone(caps: &[u64], what: &str)
{
    Progress::start()
        .stalled_after(REVOKE_STALL)
        .until_none(REVOKE_POLL, || {
            u64::try_from(caps.iter().filter(|&&cap| !gone(cap)).count()).unwrap_or(u64::MAX)
        })
        .unwrap_or_else(|why| {
            panic!("blk_regions: {what}: a cap of what ended was not revoked; {why}")
        });
}

/// The label a `BLK_REGION_STATE` on the region cap `cap` is answered, or `None`
/// when the call fails, the cap revoked.
fn state(cap: u64) -> Option<u64>
{
    let msg = IpcMessage::new(blk_labels::BLK_REGION_STATE);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(cap, &msg, current_ipc_buf()) }.ok()?;
    blk_region::state(&reply)
}

/// A look at the liveness cap `liveness` for the waits of `ipc::blk_region`, whose
/// time is over once the system makes no progress ([`Progress`]).
fn look_at(liveness: u64) -> impl Fn(u64) -> Seen
{
    let progress = RefCell::new(Progress::start().stalled_after(REVOKE_STALL));
    move |ms| {
        let mut progress = progress.borrow_mut();
        progress.look();
        if progress.over()
        {
            Seen::TimeUp
        }
        else
        {
            blk_region::look(liveness, ms)
        }
    }
}

/// Wait until the driver has signalled that the device's access to an ended region,
/// whose caps svctest holds as `cap` and `liveness`, was withdrawn, and has
/// revoked the region cap; then drop the liveness cap, which the driver leaves to
/// its client.
fn await_ended(cap: u64, liveness: u64, what: &str)
{
    assert_eq!(
        blk_region::withdrawn(look_at(liveness), || state(cap)),
        Withdrawal::Done,
        "blk_regions: {what}: the device's access to the ended region"
    );
    await_gone(&[cap], what);
    syscall::cap_delete(liveness).unwrap_or_else(|e| {
        panic!("blk_regions: {what}: the ended region's liveness cap was taken away ({e})")
    });
}

/// A region svctest registered: its region and liveness caps, the grant it
/// covers, and where svctest maps that grant.
struct Region
{
    cap: u64,
    liveness: u64,
    grant: u64,
    grant_id: u64,
    range: std::os::seraph::ReservedRange,
}

impl Region
{
    /// Register a region of a fresh [`REGION_PAGES`]-page grant on
    /// `partition` with the device's `access`: the region, or the
    /// driver's refusal label, the grant then released.
    fn register(partition: u64, access: u64, what: &str) -> Result<Self, u64>
    {
        Self::register_pages(partition, access, REGION_PAGES, what)
    }

    /// [`Self::register`] with a grant of `pages` pages.
    fn register_pages(partition: u64, access: u64, pages: u32, what: &str) -> Result<Self, u64>
    {
        let region = Self::begin(partition, access, pages, what)?;
        match region.mapped()
        {
            Mapped::Ready => Ok(region),
            Mapped::Refused(label) =>
            {
                region.unregister(what);
                Err(label)
            }
            state @ (Mapped::Ended | Mapped::Gone | Mapped::Waiting) =>
            {
                panic!("blk_regions: {what}: the region was not mapped ({state:?})")
            }
        }
    }

    /// How the registration came out, waited for ([`blk_region::mapped`]).
    fn mapped(&self) -> Mapped
    {
        blk_region::mapped(look_at(self.liveness), || state(self.cap))
    }

    /// Register a region of a fresh grant of `pages` pages on `partition` with the
    /// device's `access`, and do not wait until it is mapped for the device: the
    /// region, or the driver's refusal label, the grant then released.
    fn begin(partition: u64, access: u64, pages: u32, what: &str) -> Result<Self, u64>
    {
        let (grant, grant_id) = super::memmgr::try_request_contiguous(pages)
            .unwrap_or_else(|label| panic!("blk_regions: {what}: grant refused ({label:#x})"));
        let pages = u64::from(pages);
        let range = std::os::seraph::reserve_pages(pages)
            .unwrap_or_else(|_| panic!("blk_regions: {what}: reserving {pages} pages failed"));
        // SAFETY: `range` is a fresh reservation from the per-process arena,
        // owned here: VA no Rust object or IPC page occupies.
        unsafe {
            std::os::seraph::mem_map_funded(
                grant,
                startup_info().self_aspace,
                range.va_start(),
                0,
                pages,
                syscall::MAP_READ | syscall::MAP_WRITABLE,
            )
        }
        .unwrap_or_else(|e| panic!("blk_regions: {what}: mapping the grant failed ({e})"));
        let rights = if access == blk_labels::REGION_DEVICE_READS
        {
            syscall::RIGHTS_MEM_MAP
        }
        else
        {
            syscall::RIGHTS_MEM_MAP_RW
        };
        let lent = syscall::cap_derive(grant, rights)
            .unwrap_or_else(|e| panic!("blk_regions: {what}: deriving the lent cap failed ({e})"));
        let msg = IpcMessage::builder(blk_labels::BLK_REGISTER_REGION)
            .word(0, access)
            .cap(lent)
            .build();
        let reply = call(partition, &msg, what);
        // A cap a refused transfer left here is freed; a moved one's handle
        // is stale (docs/ipc-design.md § Message Format).
        let _ = syscall::cap_delete(lent);
        let region = Self {
            cap: 0,
            liveness: 0,
            grant,
            grant_id,
            range,
        };
        match (reply.label, reply.caps())
        {
            (blk_errors::SUCCESS, &[cap, liveness]) => Ok(Self {
                cap,
                liveness,
                ..region
            }),
            (blk_errors::SUCCESS, caps) =>
            {
                panic!(
                    "blk_regions: {what}: BLK_REGISTER_REGION replied {} caps",
                    caps.len()
                )
            }
            (label, _) =>
            {
                region.release(what);
                Err(label)
            }
        }
    }

    /// `BLK_READ_REGION` or `BLK_WRITE_REGION` (`label`) of `count` blocks at
    /// partition LBA `lba` and byte `offset` in the region: the reply label.
    fn transfer(&self, label: u64, lba: u64, count: u64, offset: u64, what: &str) -> u64
    {
        if label == blk_labels::BLK_WRITE_REGION
        {
            return self.write(lba, count, offset, 0, what);
        }
        let msg = IpcMessage::builder(label)
            .word(0, lba)
            .word(1, count)
            .word(2, offset)
            .build();
        call(self.cap, &msg, what).label
    }

    /// `BLK_WRITE_REGION` as [`Self::transfer`] sends it, with the flags word
    /// `flags`: the reply label.
    fn write(&self, lba: u64, count: u64, offset: u64, flags: u64, what: &str) -> u64
    {
        let msg = IpcMessage::builder(blk_labels::BLK_WRITE_REGION)
            .word(0, lba)
            .word(1, count)
            .word(2, offset)
            .word(3, flags)
            .build();
        call(self.cap, &msg, what).label
    }

    /// `label`'s transfer, which must succeed.
    fn transfer_ok(&self, label: u64, lba: u64, count: u64, offset: u64, what: &str)
    {
        assert_eq!(
            self.transfer(label, lba, count, offset, what),
            blk_errors::SUCCESS,
            "blk_regions: {what}"
        );
    }

    /// The address of byte `offset` of the region in svctest's mapping, with
    /// `len` bytes from it inside the region.
    fn at(&self, offset: usize, len: usize) -> *mut u8
    {
        let end = offset
            .checked_add(len)
            .expect("blk_regions: region span overflowed");
        let size = page()
            .checked_mul(
                usize::try_from(self.range.page_count()).expect("a page count fits a usize"),
            )
            .expect("blk_regions: region size overflowed");
        assert!(end <= size, "blk_regions: a copy past the region's end");
        let base = usize::try_from(self.range.va_start()).expect("a VA fits a usize");
        base.checked_add(offset)
            .expect("blk_regions: region address overflowed") as *mut u8
    }

    /// Copy `data` into the region at byte `offset`.
    fn put(&self, offset: usize, data: &[u8])
    {
        let to = self.at(offset, data.len());
        // SAFETY: `at` checked that the span lies in the region, which this
        // process maps read-write; no Rust reference points into it, and no
        // transfer of the region is in flight (each is a synchronous call).
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), to, data.len()) };
    }

    /// The `len` bytes of the region at byte `offset`.
    fn get(&self, offset: usize, len: usize) -> Vec<u8>
    {
        let from = self.at(offset, len);
        let mut out = vec![0u8; len];
        // SAFETY: as in `put`.
        unsafe { core::ptr::copy_nonoverlapping(from, out.as_mut_ptr(), len) };
        out
    }

    /// `BLK_UNREGISTER_REGION`, which must succeed and end the region
    /// ([`await_ended`]); then release the grant.
    fn unregister(self, what: &str)
    {
        self.end(what);
        await_ended(self.cap, self.liveness, what);
        self.release(what);
    }

    /// `BLK_UNREGISTER_REGION`, which must succeed, after which no request on the
    /// region cap is served.
    fn end(&self, what: &str)
    {
        let msg = IpcMessage::new(blk_labels::BLK_UNREGISTER_REGION);
        assert_eq!(
            call(self.cap, &msg, what).label,
            blk_errors::SUCCESS,
            "blk_regions: {what}: BLK_UNREGISTER_REGION status"
        );
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let after = unsafe { ipc::ipc_call(self.cap, &msg, current_ipc_buf()) };
        assert!(
            after.is_err() || after.is_ok_and(|r| r.label != blk_errors::SUCCESS),
            "blk_regions: {what}: a request on the unregistered region's cap was served"
        );
    }

    /// Unmap the grant, release it, and give back the reservation.
    fn release(self, what: &str)
    {
        // SAFETY: `range` is the span `register` mapped in this process's
        // own address space, and no Rust reference points into it.
        unsafe {
            syscall::mem_unmap(
                startup_info().self_aspace,
                self.range.va_start(),
                self.range.page_count(),
            )
        }
        .unwrap_or_else(|e| panic!("blk_regions: {what}: mem_unmap failed ({e})"));
        std::os::seraph::unreserve_pages(self.range);
        super::memmgr::release_grant(self.grant, self.grant_id);
    }
}

/// One page of bytes counting up from `seed`.
fn pattern(seed: u8) -> Vec<u8>
{
    (0..=u8::MAX)
        .cycle()
        .take(page())
        .map(|i| seed.wrapping_add(i))
        .collect()
}

/// The registered-region labels against the first block device's driver; see
/// the module documentation for the cases.
fn blk_regions_phase(caps: &Caps)
{
    assert_ne!(
        caps.block_class, 0,
        "blk_regions: no devmgr.class.block seed"
    );
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let disk = unsafe { ipc::first_device(caps.block_class, current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("blk_regions: QUERY_DEVICE on the block class ({e:?})"));
    let scratch = scratch_partition(disk);
    let (partition, block, blocks) = (scratch.cap, scratch.block, scratch.blocks);
    let per_page = syscall_abi::PAGE_SIZE
        .checked_div(block)
        .expect("block size checked nonzero");
    let span = per_page
        .checked_mul(u64::from(REGION_PAGES))
        .expect("blk_regions: region span overflowed");

    let a = Region::register(
        partition,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "region a",
    )
    .unwrap_or_else(|label| panic!("blk_regions: region a refused ({label:#x})"));
    a.transfer_ok(
        blk_labels::BLK_READ_REGION,
        0,
        span,
        0,
        "saving the scratch blocks",
    );
    let saved = a.get(0, page().checked_mul(2).expect("two pages fit a usize"));

    gate_refusals(partition, a.cap, scratch.grant);
    round_trip(&a, per_page);
    refusals(&a, per_page, blocks);
    durable_writes(&a, partition, per_page);
    read_only_grant(&a, disk, partition, per_page);
    disks_of_the_driver(disk, partition);
    let (b, read_only) = own_regions(&a, partition, per_page);
    region_limit(partition);

    a.put(0, &saved);
    a.transfer_ok(
        blk_labels::BLK_WRITE_REGION,
        0,
        span,
        0,
        "restoring the scratch blocks",
    );
    unregistration(&a, b, per_page);
    read_only.unregister("read-only region");
    a.unregister("region a");

    many_regions(disk);
    dead_childs_region(partition);
    revoked_memory(partition);
    released_while_mapped(partition);
    retype_while_mapped(partition);
    devmgr_held(caps.debug_authority, disk);
    backlog_of_one_grant(caps.debug_authority, disk);
    retire_ends_the_holder(disk, &scratch);

    let _ = syscall::cap_delete(disk);
    std::os::seraph::log!("blk_regions: blocks of {}", byte_size::ByteSize(block));
}

/// A grant of the scratch partition.
struct Scratch
{
    /// The partition cap.
    cap: u64,
    /// The grant cap.
    grant: u64,
    /// The disk's block size in bytes.
    block: u64,
    /// The partition's length in blocks.
    blocks: u64,
}

/// Register the scratch partition on the whole-disk cap `disk`, read-write.
fn scratch_partition(disk: u64) -> Scratch
{
    scratch_partition_for(disk, blk_labels::PARTITION_READ_WRITE)
}

/// Register the scratch partition on the whole-disk cap `disk` with the access
/// word `access`.
fn scratch_partition_for(disk: u64, access: u64) -> Scratch
{
    let (block, disk_blocks) = geometry(disk, "whole disk");
    assert!(
        block != 0 && syscall_abi::PAGE_SIZE.is_multiple_of(block),
        "blk_regions: a block size of {block} bytes does not divide a page"
    );
    let in_blocks = |bytes: u64| {
        bytes
            .checked_div(block)
            .expect("block size checked nonzero")
    };
    let blocks = in_blocks(SCRATCH_END - SCRATCH_BASE);
    assert!(
        disk_blocks >= in_blocks(SCRATCH_END),
        "blk_regions: the disk's {disk_blocks} blocks end before the scratch range"
    );
    let msg = IpcMessage::builder(blk_labels::REGISTER_PARTITION)
        .word(0, in_blocks(SCRATCH_BASE))
        .word(1, blocks)
        .word(2, access)
        .build();
    let reply = call(disk, &msg, "REGISTER_PARTITION");
    let (cap, grant) = match (reply.label, reply.caps())
    {
        (blk_errors::SUCCESS, &[cap, grant]) => (cap, grant),
        (label, caps) => panic!(
            "blk_regions: REGISTER_PARTITION status {label:#x} with {} caps",
            caps.len()
        ),
    };
    assert_eq!(
        geometry(cap, "scratch partition"),
        (block, blocks),
        "blk_regions: the scratch partition's geometry"
    );
    Scratch {
        cap,
        grant,
        block,
        blocks,
    }
}

/// The refusals of the driver's gate, on `partition`, a client badge with no
/// right whose cap carries `GRANT`, and on `region` and `grant`, badges of the
/// region and grant kinds whose caps carry none: a label the driver does not
/// serve, among them the two numbers its table leaves unassigned; a request on
/// a cap of another kind;
/// `REGISTER_PARTITION` without the mount right; and a data word or a capability
/// more or fewer than the label asks. The gate refuses each before a handler
/// reads the request, so none of them needs the region or the partition again.
fn gate_refusals(partition: u64, region: u64, grant: u64)
{
    let gate = |send, server| GateCheck {
        table: &blk_labels::TABLE,
        send,
        server,
        phase: "blk_regions",
    };
    let on_partition = gate(partition, "virtio-blk, on a partition cap");
    on_partition.refuses_unknown_label();
    on_partition.refuses_other_label(3);
    on_partition.refuses_other_label(4);
    on_partition.refuses_fault();
    on_partition.refuses_missing_right(blk_labels::REGISTER_PARTITION);
    for label in [
        blk_labels::BLK_READ_REGION,
        blk_labels::BLK_WRITE_REGION,
        blk_labels::BLK_UNREGISTER_REGION,
        blk_labels::BLK_REGION_STATE,
        blk_labels::BLK_RETIRE_PARTITION,
    ]
    {
        on_partition.refuses_wrong_kind(label);
    }
    for label in [
        blk_labels::BLK_GET_GEOMETRY,
        blk_labels::BLK_REGISTER_REGION,
        blk_labels::BLK_FLUSH,
    ]
    {
        on_partition.refuses_extra_words(label);
        on_partition.refuses_extra_caps(label);
    }
    on_partition.refuses_too_few_words(blk_labels::BLK_REGISTER_REGION);

    let on_region = gate(region, "virtio-blk, on a region cap");
    for label in [
        blk_labels::REGISTER_PARTITION,
        blk_labels::BLK_GET_GEOMETRY,
        blk_labels::BLK_REGISTER_REGION,
        blk_labels::BLK_RETIRE_PARTITION,
        blk_labels::BLK_FLUSH,
        blk_labels::BLK_GET_DISK,
    ]
    {
        on_region.refuses_wrong_kind(label);
    }
    for label in [blk_labels::BLK_READ_REGION, blk_labels::BLK_WRITE_REGION]
    {
        on_region.refuses_too_few_words(label);
        on_region.refuses_extra_words(label);
    }
    on_region.refuses_extra_words(blk_labels::BLK_UNREGISTER_REGION);
    on_region.refuses_extra_words(blk_labels::BLK_REGION_STATE);

    let on_grant = gate(grant, "virtio-blk, on a grant cap");
    for label in [
        blk_labels::REGISTER_PARTITION,
        blk_labels::BLK_GET_GEOMETRY,
        blk_labels::BLK_REGISTER_REGION,
        blk_labels::BLK_READ_REGION,
        blk_labels::BLK_WRITE_REGION,
        blk_labels::BLK_UNREGISTER_REGION,
        blk_labels::BLK_REGION_STATE,
        blk_labels::BLK_FLUSH,
        blk_labels::BLK_GET_DISK,
    ]
    {
        on_grant.refuses_wrong_kind(label);
    }
    on_grant.refuses_extra_words(blk_labels::BLK_RETIRE_PARTITION);
}

/// With three regions on `partition`, a fourth registers and a fifth is
/// refused `REGION_LIMIT`; the fourth is then unregistered.
fn region_limit(partition: u64)
{
    let extra = Region::register(
        partition,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "region 4",
    )
    .unwrap_or_else(|label| panic!("blk_regions: a fourth region refused ({label:#x})"));
    match Region::register(
        partition,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "region 5",
    )
    {
        Err(label) => assert_eq!(
            label,
            blk_errors::REGION_LIMIT,
            "blk_regions: a region past {MAX_REGIONS_PER_PARTITION} on one partition"
        ),
        Ok(_) => panic!(
            "blk_regions: a region past {MAX_REGIONS_PER_PARTITION} on one partition was \
             registered"
        ),
    }
    extra.unregister("region 4");
}

/// Register [`MANY_GRANTS`] grants of the scratch range on `disk` and
/// [`MAX_REGIONS_PER_PARTITION`] regions on each. One disk's regions are
/// bounded by its live grants and by devmgr's `MAX_MAPPINGS_PER_DEVICE`, past
/// which virtio-blk refuses a registration `REGION_LIMIT`; these 80 and the
/// regions already on the disk stay under it. They pass the bindings of
/// virtio-blk's first sweep queue (64), so the driver makes a second, and
/// their capabilities pass the `CSpace` slots it starts with, so it tops those up. A read
/// through the last region must succeed; each grant's retire must then end its
/// regions, whose region caps are revoked, and the grants are deleted.
fn many_regions(disk: u64)
{
    let mut grants = Vec::with_capacity(MANY_GRANTS);
    for g in 0..MANY_GRANTS
    {
        let grant = scratch_partition(disk);
        let mut regions = Vec::with_capacity(MAX_REGIONS_PER_PARTITION);
        for r in 0..MAX_REGIONS_PER_PARTITION
        {
            let what = format!("region {r} of grant {g}");
            let region = Region::register(grant.cap, blk_labels::REGION_DEVICE_READS_WRITES, &what)
                .unwrap_or_else(|label| panic!("blk_regions: {what} refused ({label:#x})"));
            regions.push(region);
        }
        grants.push((grant, regions));
    }
    grants
        .last()
        .and_then(|(_, regions)| regions.last())
        .expect("blk_regions: many regions registered")
        .transfer_ok(
            blk_labels::BLK_READ_REGION,
            0,
            1,
            0,
            "a read through the last of many regions",
        );
    for (grant, regions) in grants
    {
        end_scratch(&grant, "the retire of a grant of many regions");
        for region in regions
        {
            await_ended(
                region.cap,
                region.liveness,
                "one of many regions, its grant retired",
            );
            region.release("one of many regions");
        }
    }
}

/// Unregister `b`, whose region cap svctest derived copies from: every copy
/// must be revoked, a read on the region cap must fail to be delivered, and
/// `a`, beside it, must still read.
fn unregistration(a: &Region, b: Region, per_page: u64)
{
    let b_cap = b.cap;
    let copies: Vec<u64> = (0..REGION_CAP_COPIES)
        .map(|_| {
            syscall::cap_derive(b_cap, syscall::RIGHTS_EP_SEND)
                .expect("blk_regions: a copy of region b's cap")
        })
        .collect();
    b.unregister("region b");
    await_gone(&copies, "the copies of region b's cap");
    let dead = IpcMessage::builder(blk_labels::BLK_READ_REGION)
        .word(0, 0)
        .word(1, per_page)
        .word(2, 0)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let after = unsafe { ipc::ipc_call(b_cap, &dead, current_ipc_buf()) };
    assert!(
        after.is_err(),
        "blk_regions: a read on an unregistered region's cap was delivered"
    );
    a.transfer_ok(
        blk_labels::BLK_READ_REGION,
        0,
        per_page,
        0,
        "a read on a region beside an unregistered one",
    );
}

/// A pattern written from page 1 of `a` reads back into page 0.
fn round_trip(a: &Region, per_page: u64)
{
    let want = pattern(0x31);
    a.put(page(), &want);
    a.transfer_ok(
        blk_labels::BLK_WRITE_REGION,
        0,
        per_page,
        syscall_abi::PAGE_SIZE,
        "a write",
    );
    a.put(0, &vec![0u8; page()]);
    a.transfer_ok(blk_labels::BLK_READ_REGION, 0, per_page, 0, "a read");
    assert!(
        a.get(0, page()) == want,
        "blk_regions: a read did not return what the write before it wrote"
    );
}

/// Transfers on `a` that the driver must refuse: past the region's end, at
/// an unaligned offset, and past the partition's end (`blocks` long).
fn refusals(a: &Region, per_page: u64, blocks: u64)
{
    let region_bytes = syscall_abi::PAGE_SIZE
        .checked_mul(u64::from(REGION_PAGES))
        .expect("blk_regions: region size overflowed");
    let cases = [
        (
            "a run past the region's end",
            blk_labels::BLK_WRITE_REGION,
            0,
            per_page
                .checked_add(1)
                .expect("a page's blocks plus one fit"),
            syscall_abi::PAGE_SIZE,
            blk_errors::INVALID_MEMORY_CAP,
        ),
        (
            "a run at the region's end",
            blk_labels::BLK_READ_REGION,
            0,
            1,
            region_bytes,
            blk_errors::INVALID_MEMORY_CAP,
        ),
        (
            "an offset off a block boundary",
            blk_labels::BLK_READ_REGION,
            0,
            1,
            1,
            blk_errors::INVALID_MEMORY_CAP,
        ),
        (
            "a run past the partition's end",
            blk_labels::BLK_READ_REGION,
            blocks
                .checked_sub(1)
                .expect("the scratch partition is not empty"),
            2,
            0,
            blk_errors::OUT_OF_BOUNDS,
        ),
    ];
    for (what, label, lba, count, offset, want) in cases
    {
        assert_eq!(
            a.transfer(label, lba, count, offset, what),
            want,
            "blk_regions: {what}"
        );
    }
}

/// `BLK_FLUSH` on `partition` is served, by a driver whose device offers the flush
/// as every one QEMU makes does, and a write on `a` with `WRITE_FUA` reads back as
/// one without; a flag the contract does not define is refused, and writes nothing.
fn durable_writes(a: &Region, partition: u64, per_page: u64)
{
    let (kept, lost) = (pattern(0x47), pattern(0xB8));
    a.put(0, &kept);
    assert_eq!(
        a.write(0, per_page, 0, blk_labels::WRITE_FUA, "a durable write"),
        blk_errors::SUCCESS,
        "blk_regions: a durable write"
    );
    a.put(0, &lost);
    for flags in [1 << 1, 1 << 63, (1 << 1) | blk_labels::WRITE_FUA]
    {
        assert_eq!(
            a.write(0, per_page, 0, flags, "a write with an unknown flag"),
            blk_errors::UNKNOWN_FLAG,
            "blk_regions: a write with the flags {flags:#x}"
        );
    }
    let flush = IpcMessage::new(blk_labels::BLK_FLUSH);
    assert_eq!(
        call(partition, &flush, "a flush").label,
        blk_errors::SUCCESS,
        "blk_regions: BLK_FLUSH"
    );
    a.transfer_ok(
        blk_labels::BLK_READ_REGION,
        0,
        per_page,
        0,
        "a read after a durable write",
    );
    assert!(
        a.get(0, page()) == kept,
        "blk_regions: what a durable write left, a refused write and a flush after it"
    );
}

/// A grant registered read-only on `disk` serves a read, and refuses a write, a
/// durable one and a flush, on its partition cap and on a region of it, and
/// writes nothing: `a`, on the read-write grant `partition` of the same blocks,
/// reads what it wrote before. The read-write grant serves on beside it. An access
/// the contract does not define registers no grant.
fn read_only_grant(a: &Region, disk: u64, partition: u64, per_page: u64)
{
    let want = pattern(0x5D);
    a.put(0, &want);
    a.transfer_ok(
        blk_labels::BLK_WRITE_REGION,
        0,
        per_page,
        0,
        "the write under a read-only grant",
    );

    let scratch = scratch_partition_for(disk, blk_labels::PARTITION_READ_ONLY);
    let region = Region::register(
        scratch.cap,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "a read-only grant's region",
    )
    .unwrap_or_else(|label| panic!("blk_regions: a read-only grant's region ({label:#x})"));
    region.transfer_ok(
        blk_labels::BLK_READ_REGION,
        0,
        per_page,
        0,
        "a read on a read-only grant",
    );
    assert!(
        region.get(0, page()) == want,
        "blk_regions: a read on a read-only grant"
    );
    region.put(0, &pattern(0xA2));
    for flags in [0, blk_labels::WRITE_FUA]
    {
        assert_eq!(
            region.write(0, per_page, 0, flags, "a write on a read-only grant"),
            blk_errors::READ_ONLY,
            "blk_regions: a write with the flags {flags:#x} on a read-only grant"
        );
    }
    let flush = IpcMessage::new(blk_labels::BLK_FLUSH);
    for (cap, status) in [
        (scratch.cap, blk_errors::READ_ONLY),
        (partition, blk_errors::SUCCESS),
    ]
    {
        assert_eq!(
            call(cap, &flush, "a flush beside a read-only grant").label,
            status,
            "blk_regions: BLK_FLUSH on a read-only grant, then on a read-write one"
        );
    }
    a.put(0, &vec![0u8; page()]);
    a.transfer_ok(
        blk_labels::BLK_READ_REGION,
        0,
        per_page,
        0,
        "a read beside a read-only grant",
    );
    assert!(
        a.get(0, page()) == want,
        "blk_regions: a read-only grant changed the blocks it covers"
    );
    region.unregister("a read-only grant's region");
    end_scratch(&scratch, "the retire of a read-only grant");
    flush_when_retired(scratch.cap);

    for access in [0, 2, 4]
    {
        let msg = IpcMessage::builder(blk_labels::REGISTER_PARTITION)
            .word(0, 0)
            .word(1, 1)
            .word(2, access)
            .build();
        let reply = call(disk, &msg, "an access that is none");
        assert_eq!(
            (reply.label, reply.caps().len()),
            (blk_errors::REGISTER_REJECTED, 0),
            "blk_regions: REGISTER_PARTITION with the access {access}"
        );
    }
}

/// A flush on `cap`, the partition cap of a grant just retired, is refused
/// `OUT_OF_BOUNDS`, its badge naming no grant any more, until the driver's reaper
/// revokes the cap.
fn flush_when_retired(cap: u64)
{
    let flush = IpcMessage::new(blk_labels::BLK_FLUSH);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let answered =
        unsafe { ipc::ipc_call(cap, &flush, current_ipc_buf()) }.map(|reply| reply.label);
    match answered
    {
        Ok(label) => assert_eq!(
            label,
            blk_errors::OUT_OF_BOUNDS,
            "blk_regions: BLK_FLUSH on a retired grant"
        ),
        Err(e) => assert!(
            gone(cap),
            "blk_regions: BLK_FLUSH on a retired grant failed with its cap held ({e})"
        ),
    }
    await_gone(&[cap], "a retired grant's partition cap");
}

/// virtio-blk serves one disk: `BLK_GET_DISK` on its whole-disk cap `disk` names
/// it, at no sub-location and with no second capability, and refuses the next
/// number; a partition cap, which carries no mount right, asks for none. Its gate
/// refuses a `REGISTER_PARTITION` that names no access.
fn disks_of_the_driver(disk: u64, partition: u64)
{
    let ask = |number| {
        let msg = IpcMessage::builder(blk_labels::BLK_GET_DISK)
            .word(0, number)
            .build();
        let reply = call(disk, &msg, "BLK_GET_DISK");
        (reply.label, reply.words().to_vec(), reply.caps().len())
    };
    assert_eq!(
        ask(0),
        (blk_errors::SUCCESS, SubLocation::to_words(None).to_vec(), 0),
        "blk_regions: BLK_GET_DISK of the driver's disk"
    );
    for number in [1, u64::MAX]
    {
        assert_eq!(
            ask(number),
            (blk_errors::OUT_OF_BOUNDS, Vec::new(), 0),
            "blk_regions: BLK_GET_DISK of disk {number}"
        );
    }
    let gate = |send, server| GateCheck {
        table: &blk_labels::TABLE,
        send,
        server,
        phase: "blk_regions",
    };
    gate(partition, "virtio-blk, on a partition cap")
        .refuses_missing_right(blk_labels::BLK_GET_DISK);
    gate(disk, "virtio-blk, on its whole-disk cap")
        .refuses_too_few_words(blk_labels::REGISTER_PARTITION);
}

/// Register region b and a region the device only reads, beside `a`, and
/// check that each region cap names its own region: a write through each
/// takes that region's page to disk, and a read through each lands in that
/// region. Returns b and the read-only region.
fn own_regions(a: &Region, partition: u64, per_page: u64) -> (Region, Region)
{
    let b = Region::register(
        partition,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "region b",
    )
    .unwrap_or_else(|label| panic!("blk_regions: region b refused ({label:#x})"));
    let read_only = Region::register(partition, blk_labels::REGION_DEVICE_READS, "read-only")
        .unwrap_or_else(|label| panic!("blk_regions: a read-only region refused ({label:#x})"));
    assert_eq!(
        read_only.transfer(
            blk_labels::BLK_READ_REGION,
            0,
            per_page,
            0,
            "read-only read"
        ),
        blk_errors::INVALID_MEMORY_CAP,
        "blk_regions: a read into a region the device only reads"
    );

    let (in_a, in_b, in_ro) = (pattern(0x41), pattern(0x62), pattern(0x93));
    a.put(0, &in_a);
    b.put(0, &in_b);
    read_only.put(0, &in_ro);
    a.transfer_ok(
        blk_labels::BLK_WRITE_REGION,
        0,
        per_page,
        0,
        "region a's write",
    );
    b.transfer_ok(
        blk_labels::BLK_WRITE_REGION,
        per_page,
        per_page,
        0,
        "region b's write",
    );
    read_only.transfer_ok(
        blk_labels::BLK_WRITE_REGION,
        0,
        per_page,
        0,
        "read-only write",
    );
    a.put(0, &vec![0u8; page()]);
    b.put(0, &vec![0u8; page()]);
    a.transfer_ok(
        blk_labels::BLK_READ_REGION,
        per_page,
        per_page,
        0,
        "region a's read",
    );
    b.transfer_ok(
        blk_labels::BLK_READ_REGION,
        0,
        per_page,
        0,
        "region b's read",
    );
    assert!(
        a.get(0, page()) == in_b,
        "blk_regions: region a's read did not land region b's write in region a"
    );
    assert!(
        b.get(0, page()) == in_ro,
        "blk_regions: region b's read did not land the read-only region's write in region b"
    );
    (b, read_only)
}

/// A child registers a region of its own grant on a copy of `partition`,
/// hands svctest a copy of its region cap, and is killed. The driver must end
/// the registration with no request: svctest's copy is revoked, and the
/// child's pages leave memmgr's deferred list.
fn dead_childs_region(partition: u64)
{
    let baseline = super::memmgr::settled_deferred_bytes();
    let child_partition = syscall::cap_derive(partition, syscall::RIGHTS_EP_SEND_GRANT)
        .expect("blk_regions: partition cap copy");
    let (mut child, copy) = spawn_region_child(child_partition);
    assert!(
        !gone(copy),
        "blk_regions: the live child's region cap copy is gone"
    );
    child
        .kill()
        .expect("blk_regions: killing blk-region-child failed");
    let _ = child.wait();
    await_gone(&[copy], "the dead child's region");
    super::memmgr::await_deferred_at_most(
        baseline,
        "blk_regions: the dead child's region pages after its registration ended",
    );
}

/// A region whose registered Memory cap svctest revokes (the revoke of every
/// cap derived from its grant, the one it lent among them, which the driver
/// kept): the next transfer on it is refused `OUT_OF_BOUNDS`, and the driver
/// has unregistered it, svctest's region cap revoked.
fn revoked_memory(partition: u64)
{
    let region = Region::register(
        partition,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "region of a revoked cap",
    )
    .unwrap_or_else(|label| panic!("blk_regions: a region to revoke refused ({label:#x})"));
    syscall::cap_revoke_all(region.grant)
        .unwrap_or_else(|e| panic!("blk_regions: revoking the lent Memory cap failed ({e})"));
    assert_eq!(
        region.transfer(
            blk_labels::BLK_READ_REGION,
            0,
            1,
            0,
            "a read after the revoke"
        ),
        blk_errors::OUT_OF_BOUNDS,
        "blk_regions: a transfer on a region whose Memory cap was revoked"
    );
    await_ended(
        region.cap,
        region.liveness,
        "a region whose Memory cap was revoked, after its next transfer",
    );
    region.release("region of a revoked cap");
}

/// A region whose client revokes every cap derived from its grant (the one
/// the driver lent devmgr for the device's mapping among them) and releases
/// the grant to memmgr with the region still registered: the frames the
/// device's mapping still reaches stay on memmgr's deferred list, out of its
/// pool, until the driver ends the mapping, which the region's next transfer
/// makes it do (`docs/device-management.md` § DMA-Safe Teardown); then they
/// leave the deferred list.
fn released_while_mapped(partition: u64)
{
    let what = "region released while mapped";
    let baseline = super::memmgr::settled_deferred_bytes();
    let region = Region::register(partition, blk_labels::REGION_DEVICE_READS_WRITES, what)
        .unwrap_or_else(|label| panic!("blk_regions: {what}: refused ({label:#x})"));
    let (cap, liveness) = (region.cap, region.liveness);
    syscall::cap_revoke_all(region.grant).unwrap_or_else(|e| {
        panic!("blk_regions: {what}: revoking the lent Memory cap failed ({e})")
    });
    region.release(what);
    let bytes = u64::from(REGION_PAGES)
        .checked_mul(syscall_abi::PAGE_SIZE)
        .expect("blk_regions: region size overflowed");
    let held = super::memmgr::settled_deferred_bytes();
    assert!(
        held >= baseline.saturating_add(bytes),
        "blk_regions: {what}: memmgr pooled frames a device mapping still reaches \
         ({held} bytes deferred, {baseline} before)"
    );
    let read = IpcMessage::builder(blk_labels::BLK_READ_REGION)
        .word(0, 0)
        .word(1, 1)
        .word(2, 0)
        .build();
    assert_eq!(
        call(cap, &read, what).label,
        blk_errors::OUT_OF_BOUNDS,
        "blk_regions: {what}: a transfer on the released region"
    );
    await_ended(cap, liveness, what);
    super::memmgr::await_deferred_at_most(
        baseline,
        "blk_regions: the released region's pages after its mapping ended",
    );
}

/// While a region is registered, no retype carves its frames, with svctest's
/// own view of them unmapped: devmgr holds them by a user mapping while the
/// device's mapping stands (`docs/device-management.md` § DMA-Safe
/// Teardown), and the kernel refuses a retype over a mapped page
/// (`core/kernel/docs/syscalls.md` § Capability Syscalls). Once the region is
/// unregistered and the driver has signalled that the device's access was
/// withdrawn, the retype succeeds, and a registration of a Memory cap whose
/// region then holds that object is refused `DEVICE_FAULT`: devmgr refuses to
/// map it for the device. The driver signals the refusal, answers it to a transfer
/// and a `BLK_REGION_STATE` on the region, and ends the region when it is
/// unregistered.
fn retype_while_mapped(partition: u64)
{
    let what = "retype under a registered region";
    let region = Region::register(partition, blk_labels::REGION_DEVICE_READS_WRITES, what)
        .unwrap_or_else(|label| panic!("blk_regions: {what}: refused ({label:#x})"));
    // SAFETY: `range` is the span `register` mapped in this process's own
    // address space, and no Rust reference points into it.
    unsafe {
        syscall::mem_unmap(
            startup_info().self_aspace,
            region.range.va_start(),
            region.range.page_count(),
        )
    }
    .unwrap_or_else(|e| panic!("blk_regions: {what}: mem_unmap failed ({e})"));
    assert!(
        syscall::cap_create_endpoint(region.grant).is_err(),
        "blk_regions: {what}: an endpoint was retyped from frames a device mapping reaches"
    );
    region.end(what);
    await_ended(region.cap, region.liveness, what);
    let ep = syscall::cap_create_endpoint(region.grant).unwrap_or_else(|e| {
        panic!("blk_regions: {what}: the retype after the unregistration failed ({e})")
    });
    refused_by_signal(partition, region.grant, what);
    let _ = syscall::cap_delete(ep);
    std::os::seraph::unreserve_pages(region.range);
    super::memmgr::release_grant(region.grant, region.grant_id);
}

/// A registration on `partition` of `grant`, a Memory cap whose region holds an
/// endpoint: refused `DEVICE_FAULT` as [`retype_while_mapped`] says.
fn refused_by_signal(partition: u64, grant: u64, what: &str)
{
    let lent = syscall::cap_derive(grant, syscall::RIGHTS_MEM_MAP_RW)
        .unwrap_or_else(|e| panic!("blk_regions: {what}: deriving the lent cap failed ({e})"));
    let register = IpcMessage::builder(blk_labels::BLK_REGISTER_REGION)
        .word(0, blk_labels::REGION_DEVICE_READS_WRITES)
        .cap(lent)
        .build();
    let reply = call(partition, &register, what);
    // As in `Region::begin`.
    let _ = syscall::cap_delete(lent);
    let (blk_errors::SUCCESS, &[cap, liveness]) = (reply.label, reply.caps())
    else
    {
        panic!(
            "blk_regions: {what}: a registration of a region holding an endpoint replied {:#x} \
             with {} caps",
            reply.label,
            reply.caps().len()
        )
    };
    assert_eq!(
        blk_region::mapped(look_at(liveness), || state(cap)),
        Mapped::Refused(blk_errors::DEVICE_FAULT),
        "blk_regions: {what}: a region holding an endpoint"
    );
    assert_eq!(
        (state(cap), read_first_block(cap, what)),
        (Some(blk_errors::DEVICE_FAULT), blk_errors::DEVICE_FAULT),
        "blk_regions: {what}: the state of the refused region, and a transfer on it"
    );
    let unregister = IpcMessage::new(blk_labels::BLK_UNREGISTER_REGION);
    assert_eq!(
        call(cap, &unregister, what).label,
        blk_errors::SUCCESS,
        "blk_regions: {what}: BLK_UNREGISTER_REGION of the refused region"
    );
    await_ended(cap, liveness, what);
}

/// The reply label of a read of one block on the region cap `cap`.
fn read_first_block(cap: u64, what: &str) -> u64
{
    let read = IpcMessage::builder(blk_labels::BLK_READ_REGION)
        .word(0, 0)
        .word(1, 1)
        .word(2, 0)
        .build();
    call(cap, &read, what).label
}

/// What the driver of a held disk answered, `None` for a call that failed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct HeldAnswers
{
    geometry: Option<u64>,
    flushed: Option<u64>,
    registered: Option<u64>,
    retired: Option<u64>,
    read: Option<u64>,
    state: Option<u64>,
    /// Whether the read left the region's memory as it was.
    untouched: bool,
}

impl HeldAnswers
{
    /// Every request is answered: the geometry, a partition's registration and
    /// its retirement as ever, and a read and a flush, with the region's state, that
    /// the disk serves nothing yet, so that vfsd does not take the driver for a
    /// failed one.
    pub(super) fn assert(&self)
    {
        let (served, pending) = (Some(blk_errors::SUCCESS), Some(blk_errors::REGION_PENDING));
        assert_eq!(
            *self,
            Self {
                geometry: served,
                flushed: pending,
                registered: served,
                retired: served,
                read: pending,
                state: pending,
                untouched: true,
            },
            "blk_regions: what a held disk's driver answered"
        );
    }
}

/// A disk that a system sleep is to hold: a pattern on its scratch range, and a
/// region of its whole-disk cap to read it back through.
pub(super) struct HeldDisk
{
    region: Region,
    lba: u64,
    count: u64,
    /// What the scratch blocks held.
    saved: Vec<u8>,
}

impl HeldDisk
{
    /// The byte the pattern on the scratch blocks counts up from.
    const SEED: u8 = 0x5C;

    /// Write the pattern to one page of the scratch range of `disk`, a whole-disk
    /// cap.
    pub(super) fn new(disk: u64) -> Self
    {
        let (block, _) = geometry(disk, "a disk to hold");
        let in_blocks = |bytes: u64| bytes.checked_div(block).expect("a block size of zero");
        let region = Region::register(
            disk,
            blk_labels::REGION_DEVICE_READS_WRITES,
            "a held disk's region",
        )
        .unwrap_or_else(|label| panic!("blk_regions: a held disk's region refused ({label:#x})"));
        let mut held = Self {
            region,
            lba: in_blocks(SCRATCH_BASE),
            count: in_blocks(syscall_abi::PAGE_SIZE),
            saved: Vec::new(),
        };
        held.transfer_ok(blk_labels::BLK_READ_REGION, "saving a held disk's blocks");
        held.saved = held.region.get(0, page());
        held.region.put(0, &pattern(Self::SEED));
        held.transfer_ok(blk_labels::BLK_WRITE_REGION, "writing a disk to hold");
        held.region.put(0, &vec![0; page()]);
        held
    }

    fn transfer_ok(&self, label: u64, what: &str)
    {
        self.region
            .transfer_ok(label, self.lba, self.count, 0, what);
    }

    /// Ask the held disk's driver, through its whole-disk cap `disk`, for each
    /// thing vfsd asks of it. It asserts nothing: a failure while the serial driver
    /// is away too would not reach the console ([`HeldAnswers::assert`]).
    pub(super) fn ask(&self, disk: u64) -> HeldAnswers
    {
        let run = [self.lba, self.count, 0];
        let range = [self.lba, self.count, blk_labels::PARTITION_READ_WRITE];
        let registered = Self::answer(disk, blk_labels::REGISTER_PARTITION, &range);
        let retired = registered.and_then(|(_, grant)| grant).and_then(|grant| {
            let retired = Self::answer(grant, blk_labels::BLK_RETIRE_PARTITION, &[]);
            let _ = syscall::cap_delete(grant);
            retired
        });
        let label = |answer: Option<(u64, Option<u64>)>| answer.map(|(label, _)| label);
        HeldAnswers {
            geometry: label(Self::answer(disk, blk_labels::BLK_GET_GEOMETRY, &[])),
            flushed: label(Self::answer(disk, blk_labels::BLK_FLUSH, &[])),
            registered: label(registered),
            retired: label(retired),
            read: label(Self::answer(
                self.region.cap,
                blk_labels::BLK_READ_REGION,
                &run,
            )),
            state: state(self.region.cap),
            untouched: self.region.get(0, page()) == vec![0; page()],
        }
    }

    /// The status of the request `label` of `words` on `cap`, and the second
    /// capability of its reply; `None` when the call failed.
    fn answer(cap: u64, label: u64, words: &[u64]) -> Option<(u64, Option<u64>)>
    {
        let mut msg = IpcMessage::builder(label);
        for (at, &word) in words.iter().enumerate()
        {
            msg = msg.word(at, word);
        }
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(cap, &msg.build(), current_ipc_buf()) }.ok()?;
        Some((reply.label, reply.caps().get(1).copied()))
    }

    /// Once the disk serves again, the region reads what was written before, and
    /// the scratch blocks get back what they held.
    pub(super) fn assert_kept(self)
    {
        self.transfer_ok(blk_labels::BLK_READ_REGION, "reading a disk that was held");
        assert_eq!(
            self.region.get(0, page()),
            pattern(Self::SEED),
            "blk_regions: what a disk held through its suspend"
        );
        self.region.put(0, &self.saved);
        self.transfer_ok(
            blk_labels::BLK_WRITE_REGION,
            "restoring a held disk's blocks",
        );
        self.region.unregister("a held disk's region");
    }
}

/// No client of the driver waits for devmgr behind another's region: with
/// devmgr's threads suspended, so that it answers no `DMA_MAP` and no
/// `DMA_UNMAP`, as when its IOMMU driver hangs or restarts, a transfer, the
/// geometry, and the registration and the retirement of a grant are answered for
/// other clients, first with a `DMA_MAP` outstanding ([`map_outstanding`]) and
/// then with a `DMA_UNMAP` ([`unmap_outstanding`]). devmgr is held until they
/// are, and for no set time.
fn devmgr_held(authority: u64, disk: u64)
{
    let what = "devmgr held";
    let (waiting, other) = (scratch_partition(disk), scratch_partition(disk));
    let served = Region::register(
        other.cap,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "another client's region",
    )
    .unwrap_or_else(|label| panic!("blk_regions: {what}: another region ({label:#x})"));

    let devmgr = super::crash::badge_named(authority, super::timed::DEVMGR_NAME)
        .unwrap_or_else(|| panic!("blk_regions: {what}: LIST_PROCESSES lists no devmgr"));
    let mut threads = super::timed::attach(authority, devmgr, what);
    super::vfsd_sessions::list_threads_after(authority, devmgr, &mut threads, what);
    let mapped = map_outstanding(&threads, disk, waiting.cap, &served);
    unmap_outstanding(&threads, disk, &waiting, &served, mapped);
    super::timed::detach(authority, devmgr, threads, what);

    served.unregister("another client's region");
    end_scratch(&other, "the retire of the other client's grant");
}

/// The requests of clients other than the one whose region waits are answered:
/// a read on `served`, the geometry on `disk` and on a fresh grant, and that
/// grant's registration and retirement.
fn others_are_served(served: &Region, disk: u64, when: &str)
{
    served.transfer_ok(blk_labels::BLK_READ_REGION, 0, 1, 0, when);
    let fresh = scratch_partition(disk);
    geometry(disk, when);
    geometry(fresh.cap, when);
    end_scratch(&fresh, when);
}

/// What has been signalled of the end of `region`: `REGION_WITHDRAWN`,
/// `REGION_NOT_WITHDRAWN`, or 0 for nothing. The result of its registration may be
/// pending still, a wait for it having ended with the driver's own answer.
fn end_signalled(region: &Region, when: &str) -> u64
{
    match blk_region::look(region.liveness, 0)
    {
        Seen::Nothing => 0,
        Seen::Signal(bits) =>
        {
            bits & (blk_labels::REGION_WITHDRAWN | blk_labels::REGION_NOT_WITHDRAWN)
        }
        seen @ (Seen::TimeUp | Seen::NoCap) =>
        {
            panic!("blk_regions: a region's liveness Notification {when}: {seen:?}")
        }
    }
}

/// The end of `region` has not been signalled.
fn end_not_signalled(region: &Region, when: &str)
{
    assert_eq!(
        end_signalled(region, when),
        0,
        "blk_regions: the end of a region, signalled {when}"
    );
}

/// `region` waits to be mapped, says so, and serves no transfer.
fn waits_to_be_mapped(region: &Region, when: &str)
{
    assert_eq!(
        (
            state(region.cap),
            region.transfer(blk_labels::BLK_READ_REGION, 0, 1, 0, when)
        ),
        (Some(blk_errors::REGION_PENDING), blk_errors::REGION_PENDING),
        "blk_regions: the state of a region {when}, and a transfer on it"
    );
}

/// With devmgr suspended, a region of `partition` that was unregistered while the
/// driver's call to devmgr for it was outstanding. It waits and serves no transfer
/// while it stands, and [`others_are_served`].
///
/// The driver's devmgr thread takes a region some time after its registration was
/// answered. The end of one it had not taken yet is signalled before the
/// unregistration is answered, since devmgr never hears of it. Such a region shows
/// nothing, so another is registered, until the thread has taken one.
fn ended_while_asked(disk: u64, partition: u64, served: &Region, when: &str) -> Region
{
    let what = "the region devmgr is asked to map";
    let start = Instant::now();
    loop
    {
        let region = begin(partition, what);
        waits_to_be_mapped(&region, when);
        others_are_served(served, disk, when);
        region.end(what);
        match end_signalled(&region, when)
        {
            0 => return region,
            blk_labels::REGION_WITHDRAWN =>
            {}
            bits => panic!("blk_regions: the end of a region never mapped, {when}: {bits:#x}"),
        }
        await_gone(&[region.cap], what);
        let _ = syscall::cap_delete(region.liveness);
        region.release(what);
        assert!(
            start.elapsed() < THREAD_WAIT,
            "blk_regions: every region that ended {when} was withdrawn at once for {THREAD_WAIT:?}"
        );
    }
}

/// [`Region::begin`] of a region of the usual size, which must be admitted.
fn begin(partition: u64, what: &str) -> Region
{
    let access = blk_labels::REGION_DEVICE_READS_WRITES;
    Region::begin(partition, access, REGION_PAGES, what)
        .unwrap_or_else(|label| panic!("blk_regions: {what}: refused ({label:#x})"))
}

/// With devmgr's `threads` suspended, the driver asks devmgr to map a region, which
/// is unregistered meanwhile ([`ended_while_asked`]), and two more are queued behind
/// it. Each says that it waits and serves no transfer, and [`others_are_served`]. The
/// last one's grant is retired, answered meanwhile; the end of that region, which
/// devmgr never heard of, completes at once, and that of the first once devmgr runs
/// on. The region left, on `partition`, is then mapped, and is returned.
fn map_outstanding(threads: &[u64], disk: u64, partition: u64, served: &Region) -> Region
{
    let when = "with a DMA_MAP outstanding";
    let retired = scratch_partition(disk);
    let held = Suspended::new(threads, when);
    let asked = ended_while_asked(disk, partition, served, when);
    let queued = begin(partition, "a region queued behind it");
    let dropped = begin(retired.cap, "a region of a grant retired meanwhile");
    waits_to_be_mapped(&queued, when);
    waits_to_be_mapped(&dropped, when);
    others_are_served(served, disk, when);
    end_scratch(&retired, "the retire of a grant whose region waits");
    let what = "a region devmgr never heard of";
    await_ended(dropped.cap, dropped.liveness, what);
    dropped.release(what);
    others_are_served(served, disk, when);
    end_not_signalled(&asked, when);
    assert_eq!(
        state(queued.cap),
        Some(blk_errors::REGION_PENDING),
        "blk_regions: the state of a queued region {when}"
    );
    drop(held);

    let what = "a region ended while devmgr was asked for it";
    await_ended(asked.cap, asked.liveness, what);
    asked.release(what);
    assert_eq!(
        queued.mapped(),
        Mapped::Ready,
        "blk_regions: a region that waited, once devmgr runs on"
    );
    let what = "a read on a region that waited";
    queued.transfer_ok(blk_labels::BLK_READ_REGION, 0, 1, 0, what);
    queued
}

/// With devmgr's `threads` suspended, the region `mapped` is unregistered and its
/// grant `waiting`, which holds another, retired. Both are answered, and
/// [`others_are_served`]; the end of neither region is signalled until devmgr runs
/// on.
fn unmap_outstanding(threads: &[u64], disk: u64, waiting: &Scratch, served: &Region, mapped: Region)
{
    let when = "with a DMA_UNMAP outstanding";
    let second = Region::register(
        waiting.cap,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "a second region of the waiting grant",
    )
    .unwrap_or_else(|label| panic!("blk_regions: a second region: refused ({label:#x})"));
    let held = Suspended::new(threads, when);
    mapped.end("a region ended while devmgr is held");
    others_are_served(served, disk, when);
    end_scratch(waiting, "the retire of a grant while devmgr is held");
    others_are_served(served, disk, when);
    end_not_signalled(&mapped, when);
    end_not_signalled(&second, when);
    drop(held);
    for region in [mapped, second]
    {
        let what = "a region ended while devmgr was held";
        await_ended(region.cap, region.liveness, what);
        region.release(what);
    }
}

/// With [`BACKLOG_READS`] reads of one grant queued, a write through another
/// grant and a retire on the service endpoint, each queued behind them, are
/// served before most of them: the driver serves its service endpoint first
/// and gives each grant one request in turn
/// (`services/drivers/virtio/blk/README.md` § Service order), where a single
/// queue in arrival order would serve them last.
///
/// The queue forms while the driver's service thread is held suspended, and
/// the order it is then served in is read from what the reads answer, never
/// from when a thread of svctest runs: a read served before the write returns
/// the block's old bytes, and one served after it the new ones; a read served
/// before the retire succeeds, and one after it does not.
fn backlog_of_one_grant(authority: u64, disk: u64)
{
    let busy = scratch_partition(disk);
    let other = scratch_partition(disk);
    let block = usize::try_from(busy.block).expect("a block size fits a usize");
    let bytes = block
        .checked_mul(BACKLOG_READS)
        .expect("blk_regions: the backlog's bytes overflowed");
    let pages = u32::try_from(bytes.div_ceil(page())).expect("the backlog's pages fit a u32");
    let access = blk_labels::REGION_DEVICE_READS_WRITES;
    let reads = Region::register_pages(busy.cap, access, pages, "the busy grant's region")
        .unwrap_or_else(|label| panic!("blk_regions: the busy grant's region ({label:#x})"));
    let writer = Region::register(other.cap, access, "the other grant's region")
        .unwrap_or_else(|label| panic!("blk_regions: the other grant's region ({label:#x})"));
    let (read, write) = (blk_labels::BLK_READ_REGION, blk_labels::BLK_WRITE_REGION);

    writer.transfer_ok(read, 0, 1, 0, "saving the backlog's block");
    let old = writer.get(0, block);
    let new: Vec<u8> = old.iter().map(|byte| !byte).collect();
    writer.put(0, &new);

    let drivers = attached_drivers(authority);
    let service: Vec<u64> = drivers
        .iter()
        .filter_map(|(_, threads)| threads.first().copied())
        .collect();
    let answers = behind_backlog(&service, &reads, block, || {
        writer.transfer_ok(write, 0, 1, 0, "the write behind the backlog");
    });
    let mut before = 0usize;
    for (slot, answer) in answers.iter().enumerate()
    {
        assert_eq!(
            *answer,
            Some(blk_errors::SUCCESS),
            "blk_regions: a queued read"
        );
        let got = reads.get(slot.saturating_mul(block), block);
        assert!(
            got == old || got == new,
            "blk_regions: a queued read returned neither the old block nor the new one"
        );
        before = before.saturating_add(usize::from(got == old));
    }
    judge_backlog(before, "a write through another grant");

    writer.put(0, &old);
    writer.transfer_ok(write, 0, 1, 0, "restoring the backlog's block");

    let answers = behind_backlog(&service, &reads, block, || {
        retire(
            busy.grant,
            blk_errors::SUCCESS,
            "the retire behind the backlog",
        );
    });
    let before = answers
        .iter()
        .filter(|&&answer| answer == Some(blk_errors::SUCCESS))
        .count();
    judge_backlog(before, "a retire on the service endpoint");

    for (process, threads) in drivers
    {
        super::logd_restart::detach(authority, process, threads, "blk_regions: virtio-blk");
    }
    await_ended(reads.cap, reads.liveness, "the retire of the busy grant");
    await_gone(&[busy.cap], "the retire of the busy grant");
    let _ = syscall::cap_delete(busy.grant);
    reads.release("the busy grant's region");
    writer.unregister("the other grant's region");
    end_scratch(&other, "the retire of the other grant");
}

/// Attach to every virtio-blk process: each one's badge and the caps of its
/// threads, the service thread, its main one, first. With a second disk
/// attached there are two, and the process list does not say which of them
/// serves which disk.
fn attached_drivers(authority: u64) -> Vec<(u64, Vec<u64>)>
{
    let drivers = super::crash::badges_named(authority, DRIVER_NAME);
    assert!(
        !drivers.is_empty(),
        "blk_regions: LIST_PROCESSES lists no virtio-blk"
    );
    drivers
        .into_iter()
        .map(|process| {
            let (threads, _) =
                super::logd_restart::attach(authority, process, "blk_regions: virtio-blk");
            (process, threads)
        })
        .collect()
}

/// Queue [`BACKLOG_READS`] reads of block 0 on `reads`, one into each
/// `block`-byte slot of it, and then `probe`'s request, while the threads
/// `service` are suspended; let them run on, and return each read's reply
/// label, `None` for a call that ended with none.
///
/// Each thread's Thread cap tells when its request is queued: with the drivers
/// stopped, a thread blocked in its call ([`THREAD_UPCALL_IN_CALL`]) waits on
/// the endpoint. So `probe`'s request is let go once every read is queued, and
/// the drivers once it is too.
///
/// Every thread exists before the drivers stop, so none is started while the
/// disk answers nothing.
fn behind_backlog(
    service: &[u64],
    reads: &Region,
    block: usize,
    probe: impl FnOnce() + Send,
) -> Vec<Option<u64>>
{
    let (read_gate, probe_gate) = (AtomicBool::new(false), AtomicBool::new(false));
    // Give the thread's cap out, and wait to be let go.
    let pass = |gate: &AtomicBool, cap: &mpsc::Sender<u64>| {
        let _ = cap.send(std::os::seraph::thread::current_thread_cap());
        while !gate.load(Ordering::Acquire)
        {
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let await_queued = |threads: &[u64]| {
        let start = Instant::now();
        while !threads.iter().all(|&thread| {
            syscall::cap_info(thread, CAP_INFO_THREAD_UPCALL)
                .is_ok_and(|flags| flags & THREAD_UPCALL_IN_CALL != 0)
        })
        {
            assert!(
                start.elapsed() < THREAD_WAIT,
                "blk_regions: the backlog's requests were not queued"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    let (read_caps, reading) = mpsc::channel();
    let (probe_cap, probed) = mpsc::channel();
    std::thread::scope(|scope| {
        let (pass, read_gate, probe_gate) = (&pass, &read_gate, &probe_gate);
        let readers: Vec<_> = (0..BACKLOG_READS)
            .map(|slot| {
                let offset = u64::try_from(slot.saturating_mul(block)).expect("an offset fits");
                let cap = read_caps.clone();
                scope.spawn(move || {
                    let msg = IpcMessage::builder(blk_labels::BLK_READ_REGION)
                        .word(0, 0)
                        .word(1, 1)
                        .word(2, offset)
                        .build();
                    pass(read_gate, &cap);
                    // SAFETY: `current_ipc_buf` is this thread's registered
                    // IPC buffer page.
                    unsafe { ipc::ipc_call(reads.cap, &msg, current_ipc_buf()) }
                        .ok()
                        .map(|reply| reply.label)
                })
            })
            .collect();
        let probing = scope.spawn(move || {
            pass(probe_gate, &probe_cap);
            probe();
        });
        let started = |caps: &mpsc::Receiver<u64>| {
            caps.recv_timeout(THREAD_WAIT)
                .unwrap_or_else(|_| panic!("blk_regions: the backlog's threads did not start"))
        };
        let reading: Vec<u64> = (0..BACKLOG_READS).map(|_| started(&reading)).collect();
        let probed = started(&probed);

        let held = Suspended::new(service, "blk_regions: virtio-blk");
        read_gate.store(true, Ordering::Release);
        await_queued(&reading);
        probe_gate.store(true, Ordering::Release);
        await_queued(&[probed]);
        drop(held);

        probing
            .join()
            .expect("blk_regions: the probing thread panicked");
        readers
            .into_iter()
            .map(|reader| reader.join().expect("blk_regions: a reader panicked"))
            .collect()
    })
}

/// Require that fewer than half of the queued reads were served before `what`.
fn judge_backlog(before: usize, what: &str)
{
    std::os::seraph::log!(
        "blk_regions: {what} served after {before} of {BACKLOG_READS} reads queued before it"
    );
    assert!(
        before < BACKLOG_READS / 2,
        "blk_regions: {what} was served after {before} of the {BACKLOG_READS} reads of one grant \
         queued before it"
    );
}

/// `BLK_RETIRE_PARTITION` on `scratch`'s grant cap, while a thread registers
/// regions in a loop through a derivation of its partition cap: the retire ends
/// every region and every cap of the holder, no registration is served after
/// it, and the grant cap names nothing the driver serves again. The range's new
/// grant works, and is retired.
fn retire_ends_the_holder(disk: u64, scratch: &Scratch)
{
    let holder = syscall::cap_derive(scratch.cap, syscall::RIGHTS_EP_SEND_GRANT)
        .expect("blk_regions: holder's partition cap");
    let first = Region::register(
        holder,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "holder's region",
    )
    .unwrap_or_else(|label| panic!("blk_regions: the holder's region refused ({label:#x})"));
    let made = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&made);
    let racer = std::thread::Builder::new()
        .name("blk_regions_racer".into())
        .spawn(move || register_until_cut_off(holder, &seen))
        .expect("blk_regions: racer thread spawn failed");
    let start = Instant::now();
    while made.load(Ordering::Acquire) == 0
    {
        assert!(
            start.elapsed() < THREAD_WAIT && !racer.is_finished(),
            "blk_regions: the racer registered no region"
        );
        let _ = syscall::thread_yield();
    }
    retire(
        scratch.grant,
        blk_errors::SUCCESS,
        "the retire under a racing registration",
    );
    let registrations = racer.join().expect("blk_regions: racer thread panicked");
    await_ended(first.cap, first.liveness, "the holder's region, retired");
    await_gone(
        &[scratch.cap, holder],
        "the holder's caps, its grant retired",
    );
    first.release("holder's region");
    for registered in registrations
    {
        let what = "a region the racer registered, retired";
        match registered.liveness
        {
            Some(liveness) => await_ended(registered.cap, liveness, what),
            None => await_gone(&[registered.cap], what),
        }
        super::memmgr::release_grant(registered.grant, registered.grant_id);
    }

    let again = scratch_partition(disk);
    retire(scratch.grant, blk_errors::OUT_OF_BOUNDS, "a second retire");
    let _ = syscall::cap_delete(scratch.grant);
    let region = Region::register(
        again.cap,
        blk_labels::REGION_DEVICE_READS_WRITES,
        "region on the new grant",
    )
    .unwrap_or_else(|label| panic!("blk_regions: a region on the new grant refused ({label:#x})"));
    region.unregister("region on the new grant");
    end_scratch(&again, "the retire of the new grant");
}

/// See the module documentation.
fn grant_copies_end_apart_phase(caps: &Caps)
{
    let phase = "blk_grant_copies_end_apart";
    assert_ne!(caps.block_class, 0, "{phase}: no devmgr.class.block seed");
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let disk = unsafe { ipc::first_device(caps.block_class, current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{phase}: QUERY_DEVICE on the block class ({e:?})"));
    fund_copies(TREE, phase);
    let retire_grant = move |_| {
        let scratch = scratch_partition(disk);
        let mut copies = derive_many(scratch.cap, syscall::RIGHTS_EP_SEND, TREE, phase);
        let asked = Instant::now();
        end_scratch(&scratch, "the retire of a grant with many copies");
        let answered = asked.elapsed();
        copies.push(scratch.cap);
        (copies, answered, ())
    };
    assert_copies_end_apart(phase, retire_grant, |_, ()| ());
    let _ = syscall::cap_delete(disk);
}

/// Retire `scratch` and delete its grant cap. The driver ends the partition
/// cap.
fn end_scratch(scratch: &Scratch, what: &str)
{
    retire(scratch.grant, blk_errors::SUCCESS, what);
    let _ = syscall::cap_delete(scratch.grant);
}

/// `BLK_RETIRE_PARTITION` on `cap`, whose reply label must be `want`.
fn retire(cap: u64, want: u64, what: &str)
{
    let msg = IpcMessage::new(blk_labels::BLK_RETIRE_PARTITION);
    assert_eq!(call(cap, &msg, what).label, want, "blk_regions: {what}");
}

/// A region the racer registered: its region cap, its liveness cap until the
/// racer unregisters it, and the one-page grant it covers.
struct Registered
{
    cap: u64,
    liveness: Option<u64>,
    grant: u64,
    grant_id: u64,
}

/// Register one-page regions on `holder` in a loop, counting each in
/// `made`, until a call on `holder` fails, the retire having ended it.
/// At most two of its regions stay registered: past that it unregisters
/// the oldest and drops its liveness cap. It waits for no region to be mapped or
/// withdrawn, and outruns the driver's devmgr and reaper threads, so its ended regions
/// can bring it to the bound on what the driver still holds for a partition;
/// a registration refused `REGION_LIMIT` is tried again. Returns every region
/// it registered.
fn register_until_cut_off(holder: u64, made: &AtomicUsize) -> Vec<Registered>
{
    let ipc_buf = current_ipc_buf();
    let mut all: Vec<Registered> = Vec::new();
    let mut live = 0usize;
    loop
    {
        let (grant, grant_id) = super::memmgr::try_request_contiguous(1)
            .unwrap_or_else(|label| panic!("blk_regions: racer grant refused ({label:#x})"));
        let lent = syscall::cap_derive(grant, syscall::RIGHTS_MEM_MAP_RW)
            .unwrap_or_else(|e| panic!("blk_regions: racer lent cap failed ({e})"));
        let msg = IpcMessage::builder(blk_labels::BLK_REGISTER_REGION)
            .word(0, blk_labels::REGION_DEVICE_READS_WRITES)
            .cap(lent)
            .build();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(holder, &msg, ipc_buf) };
        // A derivation a failed call or a refused transfer left here is
        // freed; a moved one's handle is stale (docs/ipc-design.md § Message
        // Format).
        let _ = syscall::cap_delete(lent);
        let Ok(reply) = reply
        else
        {
            super::memmgr::release_grant(grant, grant_id);
            return all;
        };
        if reply.label == blk_errors::REGION_LIMIT && reply.caps().is_empty()
        {
            super::memmgr::release_grant(grant, grant_id);
            let _ = syscall::thread_yield();
            continue;
        }
        let &[cap, liveness] = reply.caps()
        else
        {
            panic!(
                "blk_regions: a racer registration replied {:#x} with {} caps",
                reply.label,
                reply.caps().len()
            )
        };
        all.push(Registered {
            cap,
            liveness: Some(liveness),
            grant,
            grant_id,
        });
        made.fetch_add(1, Ordering::Release);
        live = live
            .checked_add(1)
            .expect("blk_regions: racer count overflowed");
        if live > 2
        {
            let oldest = all
                .len()
                .checked_sub(live)
                .and_then(|i| all.get_mut(i))
                .expect("blk_regions: the racer's oldest live region");
            let end = IpcMessage::new(blk_labels::BLK_UNREGISTER_REGION);
            // SAFETY: as above. The end may already have taken the region, so
            // the call's outcome is not checked; its cap is, after the end.
            let _ = unsafe { ipc::ipc_call(oldest.cap, &end, ipc_buf) };
            if let Some(liveness) = oldest.liveness.take()
            {
                let _ = syscall::cap_delete(liveness);
            }
            live = live.checked_sub(1).expect("live counted above two");
        }
    }
}

/// A `blk-region-child`: fetch a partition cap and a hand-off SEND from the
/// spawner (whose endpoint arrives as this process's namespace cap), register
/// a region of a grant of its own, hand the spawner a copy of the region cap,
/// and park until killed. Exit codes: 2 = the fetch failed, 3 = the grant was
/// refused, 4 = `BLK_REGISTER_REGION` failed, 5 = the copy failed, 6 = the
/// hand-off call failed.
fn region_child_main() -> !
{
    let ipc_buf = current_ipc_buf();
    let fetch = IpcMessage::new(CHILD_FETCH_LABEL);
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let fetched = unsafe { ipc::ipc_call(std::os::seraph::root_dir_cap(), &fetch, ipc_buf) };
    let Some(&[partition, hand]) = fetched.as_ref().ok().map(IpcMessage::caps)
    else
    {
        std::process::exit(2)
    };
    let Ok((grant, _)) = super::memmgr::try_request_contiguous(REGION_PAGES)
    else
    {
        std::process::exit(3)
    };
    let register = IpcMessage::builder(blk_labels::BLK_REGISTER_REGION)
        .word(0, blk_labels::REGION_DEVICE_READS_WRITES)
        .cap(grant)
        .build();
    // SAFETY: as above.
    let reply = unsafe { ipc::ipc_call(partition, &register, ipc_buf) };
    let Some(&[region, _liveness]) = reply
        .as_ref()
        .ok()
        .filter(|r| r.label == blk_errors::SUCCESS)
        .map(IpcMessage::caps)
    else
    {
        std::process::exit(4)
    };
    let Ok(copy) = syscall::cap_derive(region, syscall::RIGHTS_EP_SEND)
    else
    {
        std::process::exit(5)
    };
    let msg = IpcMessage::builder(CHILD_HAND_LABEL).cap(copy).build();
    // SAFETY: as above.
    if unsafe { ipc::ipc_call(hand, &msg, ipc_buf) }.is_err()
    {
        std::process::exit(6);
    }
    loop
    {
        std::thread::park();
    }
}

/// Serve `ep` for a `blk-region-child`: answer its fetch with `partition`
/// and a hand-off SEND badged [`CHILD_HAND_BADGE`], and return the region
/// cap copy its hand-off carries, or `None` once the stop badge arrives. Any
/// other call is refused and its caps deleted.
fn serve_region_child(ep: u64, partition: u64) -> Option<u64>
{
    let ipc_buf = current_ipc_buf();
    let mut grant = Some(partition);
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv(ep, ipc_buf) }.expect("blk_regions server: ipc_recv");
        let handed = (msg.badge == CHILD_HAND_BADGE && msg.label == CHILD_HAND_LABEL)
            .then(|| msg.caps().first().copied())
            .flatten();
        for &cap in msg.caps().iter().skip(usize::from(handed.is_some()))
        {
            let _ = syscall::cap_delete(cap);
        }
        let done = msg.badge == CHILD_STOP_BADGE || handed.is_some();
        let reply = match grant
        {
            Some(partition) if !done && msg.label == CHILD_FETCH_LABEL =>
            {
                grant = None;
                let hand =
                    syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND_GRANT, CHILD_HAND_BADGE)
                        .expect("blk_regions server: hand-off SEND derive");
                IpcMessage::builder(0).cap(partition).cap(hand).build()
            }
            _ if done => IpcMessage::new(0),
            _ => IpcMessage::new(u64::MAX),
        };
        // SAFETY: as above.
        let _ = unsafe { ipc::ipc_reply(&reply, ipc_buf) };
        if done
        {
            return handed;
        }
    }
}

/// Spawn a `blk-region-child` on `partition` and return it with the copy of
/// its region cap it hands back.
fn spawn_region_child(partition: u64) -> (std::process::Child, u64)
{
    use std::os::seraph::process::CommandExt;

    let ep = std::os::seraph::create_endpoint().expect("blk_regions: server endpoint creation");
    let root = syscall::cap_derive(ep, syscall::RIGHTS_EP_SEND).expect("blk_regions: root SEND");
    let stop = syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND, CHILD_STOP_BADGE)
        .expect("blk_regions: stop SEND");
    let server = std::thread::Builder::new()
        .name("blk_regions_server".into())
        .spawn(move || serve_region_child(ep, partition))
        .expect("blk_regions: server thread spawn failed");
    let mut child = std::process::Command::new("/system/tests/svctest")
        .arg(REGION_CHILD_ROLE)
        .namespace_cap(root)
        .spawn()
        .expect("blk_regions: spawning blk-region-child failed");
    while !server.is_finished()
    {
        if let Some(status) = child.try_wait().expect("blk_regions: try_wait failed")
        {
            // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
            let _ = unsafe { ipc::ipc_call(stop, &IpcMessage::new(0), current_ipc_buf()) };
            let _ = server.join();
            panic!(
                "blk_regions: blk-region-child exited {status} before handing its region (2 = \
                 fetch, 3 = grant, 4 = BLK_REGISTER_REGION, 5 = copy, 6 = hand-off failed)"
            );
        }
        let _ = syscall::thread_yield();
    }
    let copy = server
        .join()
        .expect("blk_regions: server thread panicked")
        .expect("blk_regions: no region cap handed over");
    let _ = syscall::cap_delete(stop);
    let _ = syscall::cap_delete(ep);
    (child, copy)
}
