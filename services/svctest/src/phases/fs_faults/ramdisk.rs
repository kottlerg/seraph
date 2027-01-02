// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_faults/ramdisk.rs

//! RAM block device behind the `fs_faults` phase's own fatfs: a FAT16 volume
//! just past FAT12's cluster count, formatted at run time and held sparsely,
//! served over the `BLK_GET_GEOMETRY` request and the registered-region
//! labels fatfs issues (`BLK_REGISTER_REGION`, `BLK_READ_REGION`,
//! `BLK_WRITE_REGION`, `BLK_UNREGISTER_REGION`, `BLK_REGION_STATE`; [`Regions`])
//! and the flush,
//! through the gate of virtio-blk's table, with block faults armed by sector
//! and attempt, or every request failed at once ([`RamDisk::fail_all`]).
//!
//! The device has a write cache, as a disk that offers a flush does: a write
//! stays in it until a `BLK_FLUSH` or a write with `WRITE_FUA`, whose own flush
//! empties it too. [`RamDisk::cached`] names the sectors a loss of power would
//! put in doubt. A device that offers no flush ([`RamDisk::offer_no_flush`])
//! refuses both with `NO_FLUSH`.
//!
//! The device keeps a log of the reads and of the writes it served
//! ([`RamDisk::take_reads`], [`RamDisk::take_writes`]). The volume fills
//! the partition the device answers, [`TOTAL_SECTORS`] sectors, which is no
//! multiple of a page's sectors, so the page of fatfs's cache that holds the
//! last sectors runs past the end, where the device refuses a request.
//!
//! A region transfer moves up to [`RUN_PAGES`] pages of sectors, the run fill
//! fatfs issues for a sequential read, from any sector-aligned offset in its
//! region, and the server maps and copies as many pages of the region as the
//! request's sectors span.
//!
//! The device can also go away: a request carrying [`GONE_BADGE`] revokes
//! every capability derived from the block endpoint, fatfs's among them, and
//! stops the server, as a device whose partition capabilities its owner
//! revoked (services/fs/docs/fs-driver-protocol.md § Loss of the block
//! device).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use ipc::blk_labels::Op;
use ipc::gate::{Admitted, gate};
use ipc::{IpcMessage, blk_errors, blk_labels};

/// Bytes per sector, the only size fatfs reads.
pub const SECTOR: usize = 512;
/// One reserved sector (the boot sector), then one FAT copy.
const FAT_LBA: usize = 1;
/// Sectors of the FAT copy: 17 sectors hold 4352 FAT16 entries, enough for
/// the 4098 the clusters need.
const FAT_SECTORS: usize = 17;
/// The fixed root directory: 64 entries, four sectors.
const ROOT_ENTRIES: u16 = 64;
const ROOT_LBA: usize = FAT_LBA + FAT_SECTORS;
const ROOT_SECTORS: usize = 4;
/// First sector of the data region, cluster 2.
pub const DATA_LBA: usize = ROOT_LBA + ROOT_SECTORS;
/// Data clusters, one sector each: past the 4085 below which a volume is
/// FAT12, which fatfs refuses.
const CLUSTERS: usize = 4096;
/// Sectors on the volume, and in the partition the device answers.
pub const TOTAL_SECTORS: usize = DATA_LBA + CLUSTERS;
/// The volume's last cluster, in the partition's last sector.
pub const LAST_CLUSTER: u16 = 4097;
/// What an unwritten sector reads as.
const ZERO_SECTOR: [u8; SECTOR] = [0; SECTOR];
/// Pages of the largest request fatfs issues, a run fill.
#[expect(
    clippy::cast_possible_truncation,
    reason = "RUN_PAGES is 16, far below usize::MAX on every target"
)]
pub const RUN_PAGES: usize = fat_parse::RUN_PAGES as usize;
/// Sectors in one page.
const SECTORS_PER_PAGE: usize = 4096 / SECTOR;
/// Largest request fatfs issues, a run fill: `RUN_PAGES` pages of sectors.
const MAX_SECTORS_PER_REQUEST: usize = RUN_PAGES * SECTORS_PER_PAGE;

/// Badge of the phase's stop SEND on the block endpoint: a client badge with
/// no right over a reserved identity (docs/capability-model.md § Kind and
/// rights pattern).
pub const STOP_BADGE: u64 = 0x5_70B;
/// Badge of the phase's SEND that takes the device away, a client badge with
/// no right over a reserved identity as [`STOP_BADGE`] is.
pub const GONE_BADGE: u64 = 0x60E;
/// Regions the device holds at once: virtio-blk's bound for one partition.
const MAX_REGIONS: usize = 4;

/// A fault the device applies to one request.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Fault
{
    /// A write reaches no sector and is reported failed.
    DropWrite,
    /// A write reaches its sectors and is still reported failed.
    FailAfterWrite,
    /// A write reaches its sectors and is reported done, by a reply that
    /// carries a capability, which no transfer's reply may.
    CapWithWrite,
    /// A read is reported failed and fills nothing.
    FailRead,
}

impl Fault
{
    fn direction(self) -> Direction
    {
        if self == Fault::FailRead
        {
            Direction::Read
        }
        else
        {
            Direction::Write
        }
    }
}

/// What the device does with a region registration.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Registration
{
    /// Register the region and signal it ready.
    Serve,
    /// Refuse it `REGION_LIMIT` in the reply, as at the partition's bound.
    Refuse,
    /// Register the region and signal it refused for want of room, as when devmgr
    /// refuses to map it.
    RefuseLater,
    /// Register the region and signal nothing, answer the first
    /// `BLK_REGION_STATE` on it `REGION_PENDING`, and die at the second, unanswered.
    DieWaiting
    {
        /// The first was answered.
        asked: bool,
    },
}

/// Which way a block request moves sectors.
#[derive(Copy, Clone, PartialEq, Eq)]
enum Direction
{
    /// `BLK_READ_REGION`: disk to the caller's region.
    Read,
    /// `BLK_WRITE_REGION`: the caller's region to disk.
    Write,
}

/// An armed fault: it fires on the request of its direction starting at
/// `lba` after `skip` such requests have passed, then disarms.
struct Rule
{
    lba: usize,
    skip: u32,
    fault: Fault,
}

/// The volume's written sectors (every other one reads as zeros) and its
/// armed faults.
pub struct RamDisk
{
    sectors: BTreeMap<usize, Box<[u8; SECTOR]>>,
    rules: Vec<Rule>,
    /// Every read and write is answered `DEVICE_STATUS_IOERR` and moves no
    /// sector.
    failing: bool,
    /// The sectors written since the last flush.
    cached: BTreeSet<usize>,
    /// The first sector of each write with `WRITE_FUA` sent while
    /// [`RamDisk::cached`] held others, since the last
    /// [`RamDisk::take_overtakers`].
    overtakers: Vec<usize>,
    /// The next flush, a `BLK_FLUSH` or a write's, fails.
    fail_flush: bool,
    /// The requests refused because the device offers no flush; `None` for one
    /// that flushes.
    flush_refusals: Option<u32>,
    /// What the device does with every `BLK_REGISTER_REGION`.
    registration: Registration,
    /// The reply to the write being served carries a capability
    /// ([`Fault::CapWithWrite`]).
    cap_with_reply: bool,
    /// `(first sector, sectors)` of every read served since the last
    /// [`RamDisk::take_reads`].
    reads: Vec<(usize, usize)>,
    /// `(first sector, sectors)` of every write served since the last
    /// [`RamDisk::take_writes`].
    writes: Vec<(usize, usize)>,
}

/// The disk the phase and the block server thread share.
pub type SharedDisk = Arc<Mutex<RamDisk>>;

/// A geometry count as the little-endian 16-bit BPB field that holds it.
fn bpb_u16(count: usize) -> [u8; 2]
{
    u16::try_from(count)
        .expect("fs_faults volume geometry fits a 16-bit BPB field")
        .to_le_bytes()
}

/// The FAT sector that holds the entry of `cluster`.
pub fn fat_lba(cluster: u16) -> usize
{
    usize::from(cluster)
        .checked_mul(2)
        .and_then(|at| FAT_LBA.checked_add(at / SECTOR))
        .expect("FAT entry sector overflowed")
}

/// Lock the shared disk, ignoring poison: a panicking holder fails the run
/// anyway.
pub fn lock(disk: &SharedDisk) -> MutexGuard<'_, RamDisk>
{
    disk.lock().unwrap_or_else(PoisonError::into_inner)
}

impl RamDisk
{
    /// A zeroed volume with a FAT16 boot sector and the two reserved FAT
    /// entries: an empty root directory and every cluster free.
    pub fn formatted() -> SharedDisk
    {
        let mut boot = ZERO_SECTOR;
        boot[..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        boot[3..11].copy_from_slice(b"SVCTEST ");
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 1; // sectors per cluster
        boot[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved sectors
        boot[16] = 1; // FAT copies
        boot[17..19].copy_from_slice(&ROOT_ENTRIES.to_le_bytes());
        boot[19..21].copy_from_slice(&bpb_u16(TOTAL_SECTORS));
        boot[21] = 0xF8; // media descriptor
        boot[22..24].copy_from_slice(&bpb_u16(FAT_SECTORS));
        boot[510] = 0x55;
        boot[511] = 0xAA;
        let mut fat = ZERO_SECTOR;
        fat[..4].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0xFF]);
        Arc::new(Mutex::new(Self {
            sectors: BTreeMap::from([(0, Box::new(boot)), (FAT_LBA, Box::new(fat))]),
            rules: Vec::new(),
            failing: false,
            cached: BTreeSet::new(),
            overtakers: Vec::new(),
            fail_flush: false,
            flush_refusals: None,
            registration: Registration::Serve,
            cap_with_reply: false,
            reads: Vec::new(),
            writes: Vec::new(),
        }))
    }

    /// The bytes of sector `lba`.
    pub fn sector(&self, lba: usize) -> &[u8; SECTOR]
    {
        self.sectors.get(&lba).map_or(&ZERO_SECTOR, |sector| sector)
    }

    /// The FAT16 entry of `cluster`.
    pub fn fat_entry(&self, cluster: u16) -> u16
    {
        let at = usize::from(cluster)
            .checked_mul(2)
            .expect("FAT entry byte offset overflowed");
        let sector = self.sector(fat_lba(cluster));
        let entry = sector
            .get(at % SECTOR..)
            .and_then(<[u8]>::first_chunk::<2>)
            .expect("FAT entry straddles a sector");
        u16::from_le_bytes(*entry)
    }

    /// The sector of `cluster` (one sector per cluster).
    pub fn cluster_lba(cluster: u16) -> usize
    {
        DATA_LBA
            .checked_add(usize::from(cluster))
            .and_then(|lba| lba.checked_sub(2))
            .expect("cluster number outside the data area")
    }

    /// The `(sector, byte offset)` of the root directory's 8.3 entry named
    /// `sfn` (space-padded, no dot), if there is one.
    pub fn find_root_sfn(&self, sfn: &[u8; 11]) -> Option<(usize, usize)>
    {
        (ROOT_LBA..DATA_LBA).find_map(|lba| {
            self.sector(lba)
                .as_chunks::<32>()
                .0
                .iter()
                .position(|slot| slot[..11] == *sfn && slot[11] != 0x0F)
                .map(|i| (lba, i.checked_mul(32).expect("root slot offset overflowed")))
        })
    }

    /// Lay a file down on the volume past fatfs: the root directory's first
    /// slot takes the 8.3 entry `sfn` of `content`'s length, and the
    /// consecutive clusters from `first` on, chained in the FAT and ended
    /// there, take `content`, the last one zero-padded.
    pub fn place_root_file(&mut self, sfn: &[u8; 11], first: u16, content: &[u8])
    {
        let mut entry = [0u8; 32];
        entry[..11].copy_from_slice(sfn);
        entry[11] = 0x20;
        entry[26..28].copy_from_slice(&first.to_le_bytes());
        entry[28..32].copy_from_slice(
            &u32::try_from(content.len())
                .expect("a placed file's length fits its entry")
                .to_le_bytes(),
        );
        self.sector_mut(ROOT_LBA)[..32].copy_from_slice(&entry);
        let mut cluster = first;
        for (i, chunk) in content.chunks(SECTOR).enumerate()
        {
            let lba = Self::cluster_lba(cluster);
            for (byte, &value) in self.sector_mut(lba).iter_mut().zip(chunk)
            {
                *byte = value;
            }
            let last = i
                .checked_add(1)
                .and_then(|n| n.checked_mul(SECTOR))
                .is_some_and(|end| end >= content.len());
            let next = if last
            {
                0xFFFF
            }
            else
            {
                cluster
                    .checked_add(1)
                    .expect("a placed file's next cluster")
            };
            let at = usize::from(cluster)
                .checked_mul(2)
                .expect("FAT entry byte offset overflowed");
            let fat = self.sector_mut(
                FAT_LBA
                    .checked_add(at / SECTOR)
                    .expect("FAT entry sector overflowed"),
            );
            *fat.get_mut(at % SECTOR..)
                .and_then(<[u8]>::first_chunk_mut::<2>)
                .expect("FAT entry straddles a sector") = next.to_le_bytes();
            cluster = next;
        }
    }

    /// The bytes of sector `lba`, written from now on.
    fn sector_mut(&mut self, lba: usize) -> &mut [u8; SECTOR]
    {
        self.sectors
            .entry(lba)
            .or_insert_with(|| Box::new(ZERO_SECTOR))
    }

    /// Arm `fault` for the request of its direction starting at `lba` once
    /// `skip` such requests have passed.
    pub fn arm(&mut self, lba: usize, skip: u32, fault: Fault)
    {
        self.rules.push(Rule { lba, skip, fault });
    }

    /// The armed faults that have not fired, in arming order.
    pub fn unfired(&self) -> Vec<Fault>
    {
        self.rules.iter().map(|rule| rule.fault).collect()
    }

    /// Disarm every fault that has not fired.
    pub fn disarm(&mut self)
    {
        self.rules.clear();
    }

    /// Treat every region registration as `registration` says from now on.
    pub fn register_regions(&mut self, registration: Registration)
    {
        self.registration = registration;
    }

    /// Fail every read and write until [`RamDisk::serve_all`].
    pub fn fail_all(&mut self)
    {
        self.failing = true;
    }

    /// Serve reads and writes again after [`RamDisk::fail_all`].
    pub fn serve_all(&mut self)
    {
        self.failing = false;
    }

    /// The sectors written since the last flush, which a loss of power puts in
    /// doubt.
    pub fn cached(&self) -> Vec<usize>
    {
        self.cached.iter().copied().collect()
    }

    /// The first sector of each durable write sent while other sectors were
    /// still cached, since the last call: a loss of power between the two could
    /// keep the later write and lose the earlier ones.
    pub fn take_overtakers(&mut self) -> Vec<usize>
    {
        core::mem::take(&mut self.overtakers)
    }

    /// Fail the next flush, which then leaves what is cached cached.
    pub fn fail_next_flush(&mut self)
    {
        self.fail_flush = true;
    }

    /// Be a device that offers no flush from now on.
    pub fn offer_no_flush(&mut self)
    {
        self.flush_refusals = Some(0);
    }

    /// How many requests a device that offers no flush refused for it.
    pub fn flush_refusals(&self) -> u32
    {
        self.flush_refusals.unwrap_or(0)
    }

    /// Whether the device flushes, a refusal counted when it does not.
    fn flushes(&mut self) -> bool
    {
        if let Some(refused) = &mut self.flush_refusals
        {
            *refused = refused.saturating_add(1);
            return false;
        }
        true
    }

    /// Empty the write cache: the reply label.
    fn flush(&mut self) -> u64
    {
        if self.failing || core::mem::take(&mut self.fail_flush)
        {
            return blk_errors::DEVICE_STATUS_IOERR;
        }
        self.cached.clear();
        blk_errors::SUCCESS
    }

    /// Take a write's flags `flags` before its sectors, the first of which is
    /// `lba`: whether it is durable, or the label it is refused with.
    fn write_flags(&mut self, flags: u64, lba: u64) -> Result<bool, u64>
    {
        match flags
        {
            0 => Ok(false),
            blk_labels::WRITE_FUA if !self.flushes() => Err(blk_errors::NO_FLUSH),
            blk_labels::WRITE_FUA =>
            {
                if !self.cached.is_empty()
                {
                    self.overtakers.extend(usize::try_from(lba));
                }
                Ok(true)
            }
            _ => Err(blk_errors::UNKNOWN_FLAG),
        }
    }

    /// `(first sector, sectors)` of every read the device served since the
    /// last call, in order, emptying the log.
    pub fn take_reads(&mut self) -> Vec<(usize, usize)>
    {
        core::mem::take(&mut self.reads)
    }

    /// `(first sector, sectors)` of every write the device served, the
    /// failed-after-landing ones included, since the last call, in order,
    /// emptying the log.
    pub fn take_writes(&mut self) -> Vec<(usize, usize)>
    {
        core::mem::take(&mut self.writes)
    }

    /// The fault that fires on a request starting at `lba`, counting the
    /// request against every armed rule of its direction there.
    fn take_fault(&mut self, lba: usize, direction: Direction) -> Option<Fault>
    {
        let mut fired = None;
        self.rules.retain_mut(|rule| {
            if rule.lba != lba || rule.fault.direction() != direction
            {
                return true;
            }
            if rule.skip > 0
            {
                rule.skip = rule.skip.checked_sub(1).expect("fault skip counter");
                return true;
            }
            fired = fired.or(Some(rule.fault));
            false
        });
        fired
    }
}

/// A region the device holds: the Memory cap it was registered with, its
/// length, whether the device may write it, the root of its region caps and
/// the parent of its liveness Notification.
struct Region
{
    memory: u64,
    len: u64,
    writable: bool,
    root: u64,
    liveness: u64,
}

/// The regions registered with the device, by slot, the slot being the
/// identity of the region's badge, of the `blk_labels::REGION` kind as
/// virtio-blk's region badges are. The fake keeps no sole-reference binding: a
/// region stands until it is unregistered or the server stops.
#[derive(Default)]
struct Regions
{
    slots: [Option<Region>; MAX_REGIONS],
}

impl Regions
{
    /// The region of `identity`, a region badge's.
    fn get(&self, identity: u64) -> Option<&Region>
    {
        let slot = usize::try_from(identity).ok()?;
        self.slots.get(slot)?.as_ref()
    }

    /// `BLK_REGISTER_REGION` with `memory` and the access word `access`: the
    /// reply label and, on success, the region cap and the liveness cap. The
    /// device keeps `memory` on success; the caller deletes it otherwise. The
    /// bits `result`, when it has any, are signalled on the region's liveness
    /// Notification.
    fn register(
        &mut self,
        ep: u64,
        memory: u64,
        access: u64,
        result: u64,
    ) -> (u64, Option<(u64, u64)>)
    {
        let writable = match access
        {
            blk_labels::REGION_DEVICE_READS => false,
            blk_labels::REGION_DEVICE_READS_WRITES => true,
            _ => return (blk_errors::INVALID_MEMORY_CAP, None),
        };
        let len = syscall::cap_info(memory, syscall::CAP_INFO_MEMORY_SIZE).unwrap_or(0);
        if memory == 0 || len == 0
        {
            return (blk_errors::INVALID_MEMORY_CAP, None);
        }
        let Some(slot) = self.slots.iter().position(Option::is_none)
        else
        {
            return (blk_errors::REGION_LIMIT, None);
        };
        let badge = u64::try_from(slot)
            .ok()
            .and_then(blk_labels::region_badge)
            .expect("fs_faults block server: a slot is a region identity");
        let root = syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND, badge)
            .expect("fs_faults block server: region root derivation failed");
        let region_cap = syscall::cap_derive(root, syscall::RIGHTS_EP_SEND)
            .expect("fs_faults block server: region cap derivation failed");
        let liveness = std::os::seraph::object_slab_retype(
            std::os::seraph::NOTIFICATION_RETYPE_BYTES,
            |slab| syscall::cap_create_notification(slab).ok(),
        )
        .expect("fs_faults block server: liveness notification creation failed");
        let child = syscall::cap_derive(liveness, syscall::RIGHTS_NTF_WAIT)
            .expect("fs_faults block server: liveness cap derivation failed");
        if result != 0
        {
            syscall::notification_send(liveness, result)
                .expect("fs_faults block server: signalling a region's result");
        }
        if let Some(free) = self.slots.get_mut(slot)
        {
            *free = Some(Region {
                memory,
                len,
                writable,
                root,
                liveness,
            });
        }
        (blk_errors::SUCCESS, Some((region_cap, child)))
    }

    /// `BLK_UNREGISTER_REGION` of the region of `identity`: signal its end, revoke
    /// every copy of its region cap and delete the device's caps. The reply label.
    fn unregister(&mut self, identity: u64) -> u64
    {
        let Some(region) = usize::try_from(identity)
            .ok()
            .and_then(|slot| self.slots.get_mut(slot))
            .and_then(Option::take)
        else
        {
            return blk_errors::OUT_OF_BOUNDS;
        };
        let _ = syscall::notification_send(region.liveness, blk_labels::REGION_WITHDRAWN);
        Self::release(&region);
        blk_errors::SUCCESS
    }

    /// Revoke every copy of a region's cap and delete the device's caps of it. The
    /// client's liveness cap is its own.
    fn release(region: &Region)
    {
        let _ = syscall::cap_revoke_all(region.root);
        let _ = syscall::cap_delete(region.root);
        let _ = syscall::cap_delete(region.liveness);
        let _ = syscall::cap_delete(region.memory);
    }

    /// Release every region, as the server stops.
    fn clear(&mut self)
    {
        for region in self.slots.iter_mut().filter_map(Option::take)
        {
            Self::release(&region);
        }
    }
}

/// Serve the block requests fatfs sends on `ep` until a message carrying
/// [`STOP_BADGE`] or [`GONE_BADGE`]; the latter first revokes every
/// capability derived from `ep`. A region transfer maps the pages of its
/// region it spans (at most [`RUN_PAGES`] and one more, for a run that starts
/// inside a page) at a scratch range for the copy, and unmaps them.
pub fn serve(ep: u64, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let aspace = std::os::seraph::startup_info().self_aspace;
    // One page past a run, for a region transfer that starts inside a page.
    let scratch = std::os::seraph::reserve_pages(
        (RUN_PAGES as u64)
            .checked_add(1)
            .expect("a run's pages plus one fit"),
    )
    .expect("fs_faults block server: reserve_pages failed");
    let va = scratch.va_start();
    let mut regions = Regions::default();
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg =
            unsafe { ipc::ipc_recv(ep, ipc_buf) }.expect("fs_faults block server: ipc_recv failed");
        if msg.badge == STOP_BADGE || msg.badge == GONE_BADGE
        {
            // The revoke precedes the reply, so the device is gone once the
            // sender's call returns.
            if msg.badge == GONE_BADGE
            {
                syscall::cap_revoke_all(ep).expect("fs_faults block server: revoke of the device");
            }
            regions.clear();
            // Every transfer unmapped the pages it mapped there.
            std::os::seraph::unreserve_pages(scratch);
            // SAFETY: as above.
            let _ = unsafe { ipc::ipc_reply(&IpcMessage::new(0), ipc_buf) };
            return;
        }
        if msg.label == blk_labels::BLK_REGION_STATE
            && lock(disk).registration == (Registration::DieWaiting { asked: true })
        {
            // The device dies as its driver's process does: what is derived from
            // its endpoint goes, and the caller's call fails unanswered, which the
            // receive ends it with as the death of the serving thread would.
            syscall::cap_revoke_all(ep).expect("fs_faults block server: revoke of the device");
            // SAFETY: as above.
            let left = unsafe { ipc::ipc_recv_timeout(ep, ipc_buf, 1) };
            assert!(
                left.is_err(),
                "fs_faults block server: a caller after the device's revoke"
            );
            regions.clear();
            std::os::seraph::unreserve_pages(scratch);
            return;
        }
        answer(ep, disk, aspace, va, &mut regions, &msg);
    }
}

/// Answer the block request `msg` through the gate of virtio-blk's table
/// (`blk_labels::TABLE`).
///
/// Kept out of line so its reply messages take no room in [`serve`]'s frame.
#[inline(never)]
fn answer(ep: u64, disk: &SharedDisk, aspace: u64, va: u64, regions: &mut Regions, msg: &IpcMessage)
{
    let reply = match gate(&blk_labels::TABLE, msg)
    {
        Ok(admitted) => admitted_reply(ep, disk, aspace, va, regions, &admitted),
        Err(refused) => refused.reply(),
    };
    // SAFETY: `serve`'s thread, whose registered IPC buffer page this is.
    let _ = unsafe { ipc::ipc_reply(&reply, std::os::seraph::current_ipc_buf()) };
}

/// The reply to the admitted block request `request`. The device keeps a
/// registered region's Memory cap, the only cap the table admits, and deletes
/// one it registers no region of. It registers no partition and answers the
/// whole volume on any partition cap, so it refuses the two partition labels as
/// virtio-blk refuses a range it does not take and a grant it does not hold, and
/// it names no disk.
fn admitted_reply(
    ep: u64,
    disk: &SharedDisk,
    aspace: u64,
    va: u64,
    regions: &mut Regions,
    request: &Admitted<'_, Op>,
) -> IpcMessage
{
    let status = match request.op()
    {
        Op::ReadRegion => region_transfer(disk, aspace, va, regions, request, Direction::Read),
        Op::WriteRegion =>
        {
            let flags = lock(disk).write_flags(request.word(3), request.word(0));
            let durable = match flags
            {
                Ok(durable) => durable,
                Err(refusal) => return IpcMessage::new(refusal),
            };
            let status = region_transfer(disk, aspace, va, regions, request, Direction::Write);
            let status = if status == blk_errors::SUCCESS && durable
            {
                lock(disk).flush()
            }
            else
            {
                status
            };
            if core::mem::take(&mut lock(disk).cap_with_reply)
            {
                let surplus = syscall::cap_derive(ep, syscall::RIGHTS_EP_SEND)
                    .expect("fs_faults block server: derive of the surplus cap");
                return IpcMessage::builder(status).cap(surplus).build();
            }
            status
        }
        Op::GetGeometry =>
        {
            return IpcMessage::builder(blk_errors::SUCCESS)
                .word(0, SECTOR as u64)
                .word(1, TOTAL_SECTORS as u64)
                .build();
        }
        Op::RegisterRegion =>
        {
            let memory = request.caps().first().copied().unwrap_or(0);
            let registration = lock(disk).registration;
            let result = match registration
            {
                Registration::Refuse => None,
                Registration::Serve => Some(blk_labels::REGION_READY),
                Registration::RefuseLater => Some(blk_labels::REGION_REFUSED_LIMIT),
                Registration::DieWaiting { .. } => Some(0),
            };
            let (status, caps) = result.map_or((blk_errors::REGION_LIMIT, None), |result| {
                regions.register(ep, memory, request.word(0), result)
            });
            if let Some((region_cap, liveness_cap)) = caps
            {
                return IpcMessage::builder(status)
                    .cap(region_cap)
                    .cap(liveness_cap)
                    .build();
            }
            if memory != 0
            {
                let _ = syscall::cap_delete(memory);
            }
            status
        }
        Op::UnregisterRegion => regions.unregister(request.identity()),
        Op::RegionState => region_state(disk, regions, request.identity()),
        Op::Flush =>
        {
            let mut disk = lock(disk);
            if disk.flushes()
            {
                disk.flush()
            }
            else
            {
                blk_errors::NO_FLUSH
            }
        }
        Op::RegisterPartition => blk_errors::REGISTER_REJECTED,
        Op::RetirePartition | Op::GetDisk => blk_errors::OUT_OF_BOUNDS,
    };
    IpcMessage::new(status)
}

/// `BLK_REGION_STATE` of the region of `identity`: the reply label.
fn region_state(disk: &SharedDisk, regions: &Regions, identity: u64) -> u64
{
    if regions.get(identity).is_none()
    {
        return blk_errors::OUT_OF_BOUNDS;
    }
    let mut disk = lock(disk);
    match disk.registration
    {
        Registration::Serve | Registration::Refuse => blk_errors::SUCCESS,
        Registration::RefuseLater => blk_errors::REGION_LIMIT,
        Registration::DieWaiting { .. } =>
        {
            disk.registration = Registration::DieWaiting { asked: true };
            blk_errors::REGION_PENDING
        }
    }
}

/// The reply label for a request whose Memory cap the block server's map
/// refused with `error`. A map that still finds the page-table pool exhausted
/// after the funded map's top-ups is the server's own failure, not the
/// caller's, and is answered `DEVICE_FAULT`, the code a block driver gives a
/// request whose cap could not be mapped for the device; any other refusal is
/// the cap's, answered `INVALID_MEMORY_CAP`.
fn map_refusal_label(error: i64) -> u64
{
    if error == syscall_abi::SyscallError::OutOfMemory as i64
    {
        blk_errors::DEVICE_FAULT
    }
    else
    {
        blk_errors::INVALID_MEMORY_CAP
    }
}

/// The `BLK_READ_REGION` or `BLK_WRITE_REGION` `request` on the region its
/// badge names: `data[0]` LBA, `data[1]` count, `data[2]` byte offset in the
/// region. Returns the reply label, with virtio-blk's checks: the offset a
/// sector multiple, the run inside the region, a read into a writable region.
fn region_transfer(
    disk: &SharedDisk,
    aspace: u64,
    va: u64,
    regions: &Regions,
    request: &Admitted<'_, Op>,
    direction: Direction,
) -> u64
{
    let Some(region) = regions.get(request.identity())
    else
    {
        return blk_errors::OUT_OF_BOUNDS;
    };
    let (count, offset) = (request.word(1), request.word(2));
    let end = count
        .checked_mul(SECTOR as u64)
        .and_then(|bytes| bytes.checked_add(offset));
    if !offset.is_multiple_of(SECTOR as u64)
        || end.is_none_or(|end| end > region.len)
        || (direction == Direction::Read && !region.writable)
    {
        return blk_errors::INVALID_MEMORY_CAP;
    }
    transfer(
        disk,
        aspace,
        va,
        region.memory,
        request.word(0),
        count,
        direction,
        offset,
    )
}

/// Copy `count` sectors at `lba` between the disk and the region pages `cap`
/// names, from byte `at` of them, in `direction`, unless an armed fault says
/// otherwise. Returns the reply label.
#[expect(
    clippy::too_many_arguments,
    reason = "the server's scratch range, the cap and the request's words; a struct would only \
              rename them for this one private call"
)]
fn transfer(
    disk: &SharedDisk,
    aspace: u64,
    va: u64,
    cap: u64,
    lba: u64,
    count: u64,
    direction: Direction,
    at: u64,
) -> u64
{
    let (Ok(lba), Ok(count)) = (usize::try_from(lba), usize::try_from(count))
    else
    {
        return blk_errors::OUT_OF_BOUNDS;
    };
    if cap == 0 || count == 0 || count > MAX_SECTORS_PER_REQUEST
    {
        return blk_errors::INVALID_MEMORY_CAP;
    }
    if lba.saturating_add(count) > TOTAL_SECTORS
    {
        return blk_errors::OUT_OF_BOUNDS;
    }
    let mut disk = lock(disk);
    if disk.failing
    {
        return blk_errors::DEVICE_STATUS_IOERR;
    }
    let fault = disk.take_fault(lba, direction);
    if matches!(fault, Some(Fault::DropWrite | Fault::FailRead))
    {
        return blk_errors::DEVICE_STATUS_IOERR;
    }
    let prot = match direction
    {
        Direction::Read => syscall::MAP_WRITABLE,
        Direction::Write => syscall::MAP_READ,
    };
    let first_page = at / 4096;
    let Ok(in_page) = usize::try_from(at % 4096)
    else
    {
        return blk_errors::INVALID_MEMORY_CAP;
    };
    let pages = count
        .checked_mul(SECTOR)
        .and_then(|bytes| bytes.checked_add(in_page))
        .expect("fs_faults block server: transfer span overflowed")
        .div_ceil(4096);
    // SAFETY: `va` is the block server's own reservation of `RUN_PAGES + 1`
    // pages from the per-process arena, used only by this thread for one copy
    // at a time: VA no Rust object or IPC page occupies; `pages` of them,
    // at most `RUN_PAGES + 1` (a run of sectors from inside a page), are
    // mapped.
    let mapped =
        unsafe { std::os::seraph::mem_map_funded(cap, aspace, va, first_page, pages as u64, prot) };
    if let Err(e) = mapped
    {
        // A map refused part-way can leave the pages before the failing one
        // mapped (docs/userspace-memory-model.md § Page Reservations), and the
        // region's Memory cap stays registered with the server.
        // SAFETY: the same `pages` reserved pages, which no Rust reference
        // reaches.
        let _ = unsafe { syscall::mem_unmap(aspace, va, pages as u64) };
        return map_refusal_label(e);
    }
    match direction
    {
        Direction::Read => disk.reads.push((lba, count)),
        Direction::Write => disk.writes.push((lba, count)),
    }
    for i in 0..count
    {
        let offset = i
            .checked_mul(SECTOR)
            .and_then(|bytes| bytes.checked_add(in_page))
            .expect("sector copy offset overflowed");
        let page = va
            .checked_add(offset as u64)
            .expect("sector copy address overflowed") as *mut u8;
        let sector_lba = lba.checked_add(i).expect("sector copy LBA overflowed");
        match direction
        {
            Direction::Write =>
            {
                let sector = disk
                    .sectors
                    .entry(sector_lba)
                    .or_insert_with(|| Box::new(ZERO_SECTOR));
                // SAFETY: `va` maps `pages` pages for this copy, and sector `i`
                // of `count`, which `pages` holds, lies inside them;
                // `sector` is a distinct heap buffer.
                unsafe { core::ptr::copy_nonoverlapping(page, sector.as_mut_ptr(), SECTOR) };
                disk.cached.insert(sector_lba);
            }
            Direction::Read =>
            {
                let sector = disk.sector(sector_lba);
                // SAFETY: `va` maps `pages` pages for this copy, and sector
                // `i` lies inside them, as for the write arm; `sector` is the
                // disk's own buffer or the static `ZERO_SECTOR`, either way
                // distinct from the mapped page.
                unsafe { core::ptr::copy_nonoverlapping(sector.as_ptr(), page, SECTOR) };
            }
        }
    }
    disk.cap_with_reply = fault == Some(Fault::CapWithWrite);
    drop(disk);
    // SAFETY: the same `pages` reserved pages, accessed above only through
    // a raw copy; no Rust reference into them is live.
    let _ = unsafe { syscall::mem_unmap(aspace, va, pages as u64) };
    if fault == Some(Fault::FailAfterWrite)
    {
        blk_errors::DEVICE_STATUS_IOERR
    }
    else
    {
        blk_errors::SUCCESS
    }
}
