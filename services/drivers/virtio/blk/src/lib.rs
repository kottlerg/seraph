// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/lib.rs

//! Host-testable request logic of the `VirtIO` block driver.
//!
//! The driver binary (`main.rs`, `io.rs`) owns the device, the virtqueue,
//! and the IPC loop. This library holds the pure decisions those paths
//! make on client- and device-supplied values: the device geometry the
//! driver serves in logical blocks, the transfer length a client's block
//! count asks for, the grants ([`Grants`]): the partition badges the driver
//! minted and the regions registered through them, and
//! the reply label a request's outcome maps to. Each is a wire-contract
//! decision (`shared/ipc::blk_labels`, `shared/ipc::blk_errors`), so they
//! live where a host test can pin them. It also holds the registered regions
//! ([`RegionTable`]): their fresh identifiers, the per-partition bounds,
//! the badge a region cap carries and the correlator its liveness binding
//! posts, how each stands with devmgr ([`Mapping`]), and the offset and length
//! checks of a region transfer; the event queues those bindings post to, made as
//! registrations need them ([`SweepQueues`]); the work the service loop hands the
//! thread that calls devmgr ([`JobQueue`]); and the record of a request's time
//! ([`RequestTiming`]), from which the driver logs a request slower than
//! [`SLOW_REQUEST`] with the reading of where its time went ([`SlowCause`]); and
//! the hold of a system sleep on the device ([`Hold`]), with the control
//! thread's side of it ([`Relay`]), and the binding of the device's wired line,
//! which the driver gives up for one ([`LineBinding`]).

mod jobs;
mod line;
mod sleep;

use core::fmt;
use core::time::Duration;

pub use jobs::{JobQueue, Work};
pub use line::{LineBinding, LineCalls};
pub use sleep::{Hold, Relay, Relayed};

use ipc::badge::{Badge, IDENTITY_MASK, Rights};
use ipc::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use ipc::{blk_errors, blk_labels};

/// Bytes per `VirtIO` block sector: the unit of a request header's `sector`
/// field and of the `capacity` config field, whatever the device's logical
/// block size (`VirtIO` 1.2 §5.2.4, §5.2.6).
pub const VIRTIO_SECTOR_SIZE: u64 = 512;

/// Largest logical block size the driver serves: one page, the unit every
/// client reads into (a cache page, a GPT read buffer).
pub const MAX_BLOCK_SIZE: u32 = 4096;

/// `VIRTIO_BLK_F_BLK_SIZE` feature bit: the device reports its logical block
/// size in the `blk_size` config field (`VirtIO` 1.2 §5.2.3).
pub const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;

/// Byte offset of the `blk_size` field in the device config (`VirtIO` 1.2
/// §5.2.4: after `capacity`, `size_max`, `seg_max`, and `geometry`).
pub const CONFIG_BLK_SIZE_OFFSET: u32 = 20;

/// Device status byte: request completed (`VIRTIO_BLK_S_OK`, `VirtIO` 1.2 §5.2.6).
pub const VIRTIO_BLK_S_OK: u8 = 0;
/// Device status byte: I/O error (`VIRTIO_BLK_S_IOERR`).
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
/// Device status byte: request type unsupported (`VIRTIO_BLK_S_UNSUPP`).
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// The device geometry the driver serves: its logical block size, and its
/// capacity in those blocks. Every LBA and count on the wire is in logical
/// blocks; the driver converts to `VirtIO`'s 512-byte sectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry
{
    /// Logical block size in bytes: a power of two from 512 to
    /// [`MAX_BLOCK_SIZE`].
    pub block_size: u32,
    /// Device capacity in logical blocks.
    pub capacity: u64,
}

impl Geometry
{
    /// The geometry of a device reporting `capacity_sectors` 512-byte
    /// sectors, and, when it offered [`VIRTIO_BLK_F_BLK_SIZE`] (`blk_size`
    /// is `Some`), that logical block size. A device without the feature has
    /// 512-byte blocks.
    ///
    /// Returns `None` for a reported block size the driver cannot serve: not
    /// a power of two, below 512, or above [`MAX_BLOCK_SIZE`]. The value is
    /// device-written, so it is checked rather than trusted.
    #[must_use]
    pub fn new(capacity_sectors: u64, blk_size: Option<u32>) -> Option<Self>
    {
        let block_size = blk_size.unwrap_or(512);
        if !block_size.is_power_of_two() || !(512..=MAX_BLOCK_SIZE).contains(&block_size)
        {
            return None;
        }
        Some(Self {
            block_size,
            // At least 1 sector per block: the size is at least 512.
            capacity: capacity_sectors.checked_div(self::sectors_per_block(block_size))?,
        })
    }

    /// The `VirtIO` sector a logical block starts at. Exact for every LBA
    /// below `capacity`, which the driver checks before converting; `None`
    /// for an LBA whose sector is past `u64`.
    #[must_use]
    pub fn device_sector(self, lba: u64) -> Option<u64>
    {
        lba.checked_mul(sectors_per_block(self.block_size))
    }

    /// Byte length of a transfer of `block_count` blocks, as the `u32` a
    /// `VirtIO` descriptor carries.
    ///
    /// Returns `None` when `block_count` is 0, when the byte count
    /// overflows `u64`, or when it exceeds `u32::MAX`; the driver answers
    /// each with `blk_errors::INVALID_MEMORY_CAP`, as the wire contract
    /// states.
    #[must_use]
    pub fn transfer_len(self, block_count: u64) -> Option<u32>
    {
        if block_count == 0
        {
            return None;
        }
        block_count
            .checked_mul(u64::from(self.block_size))
            .and_then(|n| u32::try_from(n).ok())
    }
}

/// 512-byte sectors per logical block of `block_size` bytes.
fn sectors_per_block(block_size: u32) -> u64
{
    u64::from(block_size) / VIRTIO_SECTOR_SIZE
}

/// Partition grants the driver holds something for at once: the live ones,
/// each of whose endpoints is a member of the service loop's wait set beside
/// the service endpoint, and the retired ones the driver has not settled, whose
/// endpoint the reaper has not deleted yet or one of whose regions still counts
/// ([`MAX_UNSETTLED_REGIONS`]). One less than the members a wait set can have, the
/// service endpoint being one. A registration past it is refused
/// (`blk_errors::REGISTER_REJECTED`); `docs/limits.md` classifies the bound.
pub const MAX_GRANTS: usize = syscall_abi::WAIT_SET_MAX_MEMBERS as usize - 1;

/// Per-badge partition bound: the LBA range, in logical blocks, a
/// partition-badged caller may access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionBound
{
    pub badge: u64,
    pub base_lba: u64,
    pub length_lba: u64,
}

/// The partition grants registered on the driver, keyed by partition badge.
///
/// Each registration is one grant and takes a fresh badge, one no earlier
/// registration had, whether or not its range is already registered; a
/// retire ([`Grants::retire`], or [`Grants::settle_delivery`] for a grant
/// whose reply never reached its caller) removes the entry, and its badge
/// names nothing from then on. The table holds one entry per live grant, with
/// what the driver keeps for the grant, its endpoint, and grows on the heap
/// with them up to [`MAX_GRANTS`], against which a retired grant counts until
/// its endpoint is gone ([`Grants::grant_reaped`]) and its regions are settled.
pub struct PartitionTable<E>
{
    entries: Vec<(PartitionBound, E)>,
    /// The retired grants not settled yet. Holds room for every live grant too,
    /// taken at its registration, so retiring one never fails.
    retired: Vec<Retired>,
    /// Identity of the next fresh partition badge
    /// (`blk_labels::partition_badge`). It only grows, so no badge is minted
    /// twice; it starts above the identity devmgr's badges on the endpoint
    /// carry, and the badges it names are client badges with no right, so
    /// none is a whole-disk badge (which carries `blk_labels::MOUNT_AUTHORITY`)
    /// or a region badge (of the `blk_labels::REGION` kind). Past the
    /// identity field no badge is minted: that takes 2^48 registrations.
    next_identity: u64,
}

/// A retired grant the driver still holds something for.
struct Retired
{
    badge: u64,
    /// The reaper has deleted its endpoint.
    reaped: bool,
}

impl<E> Default for PartitionTable<E>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<E> PartitionTable<E>
{
    #[must_use]
    pub fn new() -> Self
    {
        Self {
            entries: Vec::new(),
            retired: Vec::new(),
            next_identity: ipc::devmgr_labels::DRIVER_CLIENT_IDENTITY + 1,
        }
    }

    /// The bound registered for `badge`, if any: `None` for a badge never
    /// minted or retired. Badge 0 (unbadged) never names one.
    #[must_use]
    pub fn lookup(&self, badge: u64) -> Option<PartitionBound>
    {
        self.find(badge).map(|&(bound, _)| bound)
    }

    fn find(&self, badge: u64) -> Option<&(PartitionBound, E)>
    {
        if badge == 0
        {
            return None;
        }
        self.entries.iter().find(|(b, _)| b.badge == badge)
    }

    /// Register the range `[base_lba, base_lba + length_lba)` as a new grant,
    /// keeping `endpoint` with it, and return the grant's fresh identity.
    ///
    /// The caller checks the range against the device capacity first.
    ///
    /// # Errors
    /// `endpoint`, for an empty range, past [`MAX_GRANTS`], when the
    /// fresh-identity counter has passed the identity field, or when the heap
    /// cannot grow the table or the record of its retired grants.
    pub fn register(&mut self, base_lba: u64, length_lba: u64, endpoint: E) -> Result<u64, E>
    {
        let identity = self.next_identity;
        let held = self.held();
        let Some(badge) = blk_labels::partition_badge(identity)
        else
        {
            return Err(endpoint);
        };
        if length_lba == 0
            || held >= MAX_GRANTS
            || self.entries.try_reserve(1).is_err()
            || self
                .retired
                .try_reserve(self.entries.len().saturating_add(1))
                .is_err()
        {
            return Err(endpoint);
        }
        // Within the identity field, checked above: no saturation.
        self.next_identity = identity.saturating_add(1);
        let bound = PartitionBound {
            badge,
            base_lba,
            length_lba,
        };
        self.entries.push((bound, endpoint));
        Ok(identity)
    }

    /// The grants that count against [`MAX_GRANTS`].
    fn held(&self) -> usize
    {
        self.entries.len().saturating_add(self.retired.len())
    }

    /// Take the grant `badge` names from the table, counting it as a retired
    /// one; `None` when it names none.
    fn remove(&mut self, badge: u64) -> Option<E>
    {
        let at = self
            .entries
            .iter()
            .position(|(b, _)| b.badge == badge && badge != 0)?;
        let (_, endpoint) = self.entries.swap_remove(at);
        self.retired.push(Retired {
            badge,
            reaped: false,
        });
        Some(endpoint)
    }
}

// ── Registered regions ─────────────────────────────────────────────────────

/// Regions one partition holds at once (`BLK_REGISTER_REGION`); the
/// whole-disk badge counts as one partition. swapd's three staging buffers
/// are the most one client registers; `docs/limits.md` classifies the bound.
///
/// No other count bounds the driver's regions: [`RegionTable`] and
/// [`SweepQueues`] grow as regions are registered, so the regions of one
/// disk are bounded by its live partition grants, which only a
/// `blk_labels::MOUNT_AUTHORITY` holder registers, and this bound.
pub const MAX_REGIONS_PER_PARTITION: usize = 4;

/// Registrations of one partition the driver holds something for at once: its
/// live regions, and its ended ones not settled yet. An ended region holds a
/// place in a sweep queue ([`SweepQueues`]) and its liveness Notification until
/// the service loop has applied its sole-reference post, which comes once the
/// client has deleted its liveness cap, and one in the queue of the thread that
/// unmaps it ([`JobQueue`]) and then the reaper's (`cap_reaper::Reaper`) until its
/// other capabilities are gone. Twice [`MAX_REGIONS_PER_PARTITION`], so a client
/// that replaces every region it holds is never refused for the ones it gave
/// up, while one that registers and unregisters in a loop spends its own room
/// and no other partition's; `docs/limits.md` classifies the bound.
pub const MAX_UNSETTLED_REGIONS: usize = 2 * MAX_REGIONS_PER_PARTITION;

/// Badge of the SEND on its own service endpoint through which the driver's
/// sweeper thread hands the service loop each sole-reference post, so every
/// change to the region table is made on the service loop's thread: a badge of the
/// driver's own kind (`blk_labels::DRIVER`), as [`DMA_BADGE`] is.
pub const SWEEPER_BADGE: u64 = Badge::with_identity_bits(blk_labels::DRIVER, Rights::NONE, 1).raw();

/// Badge of the SEND on its own service endpoint through which the thread that
/// calls devmgr reports each registration's result to the service loop.
pub const DMA_BADGE: u64 = Badge::with_identity_bits(blk_labels::DRIVER, Rights::NONE, 2).raw();

/// Badge of the SEND on its own service endpoint through which the control
/// thread passes devmgr's `SUSPEND` and `RESUME` to the service loop.
pub const POWER_BADGE: u64 = Badge::with_identity_bits(blk_labels::DRIVER, Rights::NONE, 3).raw();

/// Label of the sweeper thread's request to the service loop: `data[0]` the
/// correlator of a sole-reference post a sweep queue received, `data[1]` the
/// key of that queue ([`SweepQueues`]). Served on the driver's own kind
/// alone ([`OWN_TABLE`]). Above every `blk_labels` label.
pub const SWEEP: u64 = 0x100;

/// Label of the devmgr thread's report to the service loop: `data[0]` the
/// correlator of a region devmgr was asked to map, `data[1]` and `data[2]` the
/// result ([`Mapping::to_wire`]). The reply is `blk_errors::OUT_OF_BOUNDS` when the
/// region has ended meanwhile, so the thread ends it ([`Report::Ended`]), and
/// `SUCCESS` otherwise. Served as [`SWEEP`] is.
pub const MAPPED: u64 = 0x101;

/// Label of the control thread's request to the service loop to take the device
/// down ([`Hold::suspend`]), with no data word. The reply is a
/// `driver_power_labels` code. Served as [`SWEEP`] is.
pub const SUSPEND: u64 = 0x102;

/// Label of the control thread's request to the service loop to set the device
/// up again ([`Hold::resume`]); as [`SUSPEND`] otherwise.
pub const RESUME: u64 = 0x103;

/// The operations of the driver's own threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnOp
{
    /// [`SWEEP`].
    Sweep,
    /// [`MAPPED`].
    Mapped,
    /// [`SUSPEND`].
    Suspend,
    /// [`RESUME`].
    Resume,
}

/// The table the service loop checks a request from the driver's own threads
/// against, one whose badge is of the `blk_labels::DRIVER` kind; every other
/// request is `blk_labels::TABLE`'s.
pub const OWN_TABLE: Table<OwnOp, BadgeLayout> = Table::new(&[
    own_row(OwnOp::Sweep, SWEEP, 2),
    own_row(OwnOp::Mapped, MAPPED, 3),
    own_row(OwnOp::Suspend, SUSPEND, 0),
    own_row(OwnOp::Resume, RESUME, 0),
]);

/// A row of [`OWN_TABLE`]: `op` on the label `opcode`, with `words` data words.
const fn own_row(op: OwnOp, opcode: u64, words: u8) -> Row<OwnOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: blk_labels::DRIVER,
        rights: Need::Nothing,
        words: Count::exactly(words),
        caps: Count::exactly(0),
    }
}

const _: () = assert!(
    OWN_TABLE.serves_labels(&[SWEEP, MAPPED, SUSPEND, RESUME]),
    "a label of the driver's own threads has no row"
);

/// One registration: an identifier no earlier registration had, from
/// [`RegionTable`]'s counter. Identifiers are never reused, so an
/// identifier, its badge and its correlator name nothing once their region
/// has ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionId(u64);

impl RegionId
{
    /// The badge of the region cap: a region badge
    /// (`blk_labels::region_badge`) over the identifier, which a registration
    /// takes within the identity field.
    #[must_use]
    pub fn badge(self) -> u64
    {
        Badge::with_identity_bits(blk_labels::REGION, Rights::NONE, self.0).raw()
    }

    /// The correlator the region's sole-reference binding posts: the
    /// identifier.
    #[must_use]
    pub fn correlator(self) -> u64
    {
        self.0
    }

    /// The registration a correlator (or a region badge's identity) names, or
    /// `None` for a value no registration takes: 0, or one past the
    /// identity field.
    #[must_use]
    pub fn from_correlator(correlator: u64) -> Option<Self>
    {
        (correlator != 0 && correlator <= IDENTITY_MASK).then_some(Self(correlator))
    }
}

/// The device's access to a region, as `BLK_REGISTER_REGION`'s `data[0]`
/// names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionAccess
{
    /// `blk_labels::REGION_DEVICE_READS`: the device only reads the region,
    /// which serves `BLK_WRITE_REGION` alone.
    DeviceReads,
    /// `blk_labels::REGION_DEVICE_READS_WRITES`: the device reads and writes
    /// it, which serves both transfer labels.
    DeviceReadsWrites,
}

impl RegionAccess
{
    /// The access a request word names, or `None` for any other value.
    #[must_use]
    pub fn from_wire(word: u64) -> Option<Self>
    {
        match word
        {
            ipc::blk_labels::REGION_DEVICE_READS => Some(RegionAccess::DeviceReads),
            ipc::blk_labels::REGION_DEVICE_READS_WRITES => Some(RegionAccess::DeviceReadsWrites),
            _ => None,
        }
    }

    /// Whether the device may write the region, as a `BLK_READ_REGION`
    /// needs.
    #[must_use]
    pub fn device_writes(self) -> bool
    {
        self == RegionAccess::DeviceReadsWrites
    }
}

/// Why a registered region was not mapped for the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MapRefusal
{
    /// devmgr is at one of its bounds (`blk_errors::REGION_LIMIT`).
    Limit,
    /// Another refusal, or a failed call (`blk_errors::DEVICE_FAULT`).
    Fault,
}

/// How a registered region stands with devmgr, which the driver asks on a thread
/// of its own ([`JobQueue`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping
{
    /// devmgr has not answered yet.
    Pending,
    /// The device reaches the region's first byte at this device address.
    At(u64),
    /// The region was not mapped, and serves nothing until its client drops it.
    Refused(MapRefusal),
}

impl Mapping
{
    /// The `blk_errors` code that says how the region stands: the answer to a
    /// `BLK_REGION_STATE`, and, but for `SUCCESS`, to a transfer on the region.
    #[must_use]
    pub const fn state(self) -> u64
    {
        match self
        {
            Mapping::Pending => blk_errors::REGION_PENDING,
            Mapping::At(_) => blk_errors::SUCCESS,
            Mapping::Refused(MapRefusal::Limit) => blk_errors::REGION_LIMIT,
            Mapping::Refused(MapRefusal::Fault) => blk_errors::DEVICE_FAULT,
        }
    }

    /// The bit the driver signals on the region's liveness Notification once the
    /// region stands so; 0 for a pending one, which is not signalled.
    #[must_use]
    pub const fn signal(self) -> u64
    {
        match self
        {
            Mapping::Pending => 0,
            Mapping::At(_) => blk_labels::REGION_READY,
            Mapping::Refused(MapRefusal::Limit) => blk_labels::REGION_REFUSED_LIMIT,
            Mapping::Refused(MapRefusal::Fault) => blk_labels::REGION_REFUSED_FAULT,
        }
    }

    /// The two words of a [`MAPPED`] report: [`Mapping::state`], and the device
    /// address of a mapped region.
    #[must_use]
    pub const fn to_wire(self) -> [u64; 2]
    {
        let addr = match self
        {
            Mapping::At(addr) => addr,
            Mapping::Pending | Mapping::Refused(_) => 0,
        };
        [self.state(), addr]
    }

    /// The result a [`MAPPED`] report's words carry; `None` for words that carry
    /// none.
    #[must_use]
    pub const fn from_wire([state, addr]: [u64; 2]) -> Option<Self>
    {
        match state
        {
            blk_errors::SUCCESS => Some(Mapping::At(addr)),
            blk_errors::REGION_LIMIT => Some(Mapping::Refused(MapRefusal::Limit)),
            blk_errors::DEVICE_FAULT => Some(Mapping::Refused(MapRefusal::Fault)),
            _ => None,
        }
    }
}

/// Whether the device's access to an ended region was withdrawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Withdrawal
{
    /// The device reaches none of the region's frames, a region never mapped
    /// among those.
    Done,
    /// The device may still reach the frames.
    Failed,
}

impl Withdrawal
{
    /// The bit the driver signals for it on the region's liveness Notification.
    #[must_use]
    pub const fn signal(self) -> u64
    {
        match self
        {
            Withdrawal::Done => blk_labels::REGION_WITHDRAWN,
            Withdrawal::Failed => blk_labels::REGION_NOT_WITHDRAWN,
        }
    }
}

/// A registered region: the partition whose badge registered it, how it stands
/// with devmgr, its length, and the device's access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region
{
    /// The registering badge: a partition badge or a whole-disk badge. A
    /// transfer on the region is bounded by that badge's range.
    pub partition: u64,
    /// Where the device reaches it, once it does.
    pub mapping: Mapping,
    /// The region's length in bytes, the size of its Memory cap.
    pub len: u64,
    /// The device's access.
    pub access: RegionAccess,
}

impl Region
{
    /// The device address and byte length of a transfer of `block_count`
    /// blocks at byte `offset` in the region, which is mapped.
    ///
    /// Returns `None` when `offset` is not a multiple of the logical block
    /// size, when the count is refused by [`Geometry::transfer_len`], or when
    /// the run passes the region's end; the driver answers each with
    /// `blk_errors::INVALID_MEMORY_CAP`. Returns `None` for a region that is
    /// not mapped too, which the driver answers with [`Mapping::state`] before it
    /// asks for a span.
    #[must_use]
    pub fn span(&self, geometry: Geometry, offset: u64, block_count: u64) -> Option<(u64, u32)>
    {
        let Mapping::At(device_addr) = self.mapping
        else
        {
            return None;
        };
        if !offset.is_multiple_of(u64::from(geometry.block_size))
        {
            return None;
        }
        let len = geometry.transfer_len(block_count)?;
        if offset.checked_add(u64::from(len))? > self.len
        {
            return None;
        }
        Some((device_addr.checked_add(offset)?, len))
    }
}

/// One registered region, with what the driver keeps for it (`K`: its
/// capabilities).
struct Entry<K>
{
    id: RegionId,
    region: Region,
    kept: K,
}

/// An ended region the driver still holds something for, charged to the badge
/// it was registered through until its post is applied and its capabilities
/// are gone.
struct Ended<K>
{
    id: RegionId,
    partition: u64,
    kept: K,
    /// It ended while devmgr was asked to map it, so the thread that asked ends
    /// it when it reports ([`Report::Ended`]). Never cleared: a report made
    /// again gets the same answer.
    ends_at_report: bool,
    /// Its post is still to be applied.
    awaits_post: bool,
    /// The reaper has not reported it done.
    awaits_reap: bool,
}

/// What a sole-reference post did to the region table
/// ([`RegionTable::post`]).
#[derive(Debug, PartialEq, Eq)]
pub enum Post<K>
{
    /// The region was live: its client holds no liveness cap any more. It
    /// has left the table; the caller unregisters the returned region.
    Ended(RegionId, Region, K),
    /// The post was the last thing an ended region waited for: the caller deletes
    /// the liveness cap kept for it, which nobody else holds a copy of.
    Settled(K),
    /// The post names no live region and settles none: an ended one whose other
    /// capabilities are still to go, or a value no registration takes.
    Stale,
}

/// What a report of devmgr's answer did to the region table
/// ([`RegionTable::report`]).
#[derive(Debug, PartialEq, Eq)]
pub enum Report<K>
{
    /// The region stands as reported; the caller signals its client.
    Recorded(K),
    /// The region ended while devmgr was asked, so the thread that asked unmaps
    /// it and ends its capabilities.
    Ended,
    /// The region's result was known already, the report being made again after
    /// its answer was lost.
    Known,
}

/// The driver's registered regions, one heap entry for each live region.
///
/// A registration is admitted ([`RegionTable::admit`]), which takes its
/// identifier and the room for its entry, and inserted once the driver has
/// made its capabilities ([`RegionTable::insert`]), its mapping
/// [`Mapping::Pending`] until devmgr's answer is reported
/// ([`RegionTable::report`]). A region leaves the table, its entry with it, at its client's
/// unregistration ([`RegionTable::remove`]), at its partition's retire
/// ([`RegionTable::remove_one_of`]), or at its sole-reference post while it
/// is live, the end of its client's lease ([`RegionTable::post`]). The post
/// a removed region's binding still owes names no region, since no
/// identifier is taken twice, and the region stays charged to its partition
/// until that post is applied and the reaper has reported its capabilities
/// gone ([`RegionTable::reaped`]); what was kept with it is given back then. The table
/// grows with the regions; no count bounds it but [`MAX_REGIONS_PER_PARTITION`] and
/// [`MAX_UNSETTLED_REGIONS`] for each partition. Only the service loop's thread touches it.
pub struct RegionTable<K>
{
    entries: Vec<Entry<K>>,
    /// The ended regions still charged. Holds room for every live region too,
    /// taken at its admission, so ending one never fails.
    ended: Vec<Ended<K>>,
    /// Next fresh identifier. It only grows, to one past the identity
    /// field at most: reaching that takes 2^48 registrations.
    next_id: u64,
}

impl<K: Copy> Default for RegionTable<K>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<K: Copy> RegionTable<K>
{
    /// An empty table.
    #[must_use]
    pub fn new() -> Self
    {
        Self {
            entries: Vec::new(),
            ended: Vec::new(),
            next_id: 1,
        }
    }

    /// Take the identifier of a registration for `partition`, and reserve
    /// the room for its entry, so the registration is paid for before the
    /// driver maps the region. `None`, taking nothing, when `partition`
    /// already holds [`MAX_REGIONS_PER_PARTITION`] live regions or
    /// [`MAX_UNSETTLED_REGIONS`] with its ended ones still charged, the
    /// identifiers are spent, or the heap cannot grow. An identifier taken
    /// and never inserted (a registration that failed later) is not taken
    /// again: a binding made for it may still post.
    pub fn admit(&mut self, partition: u64) -> Option<RegionId>
    {
        let live = self.live_of(partition);
        if live >= MAX_REGIONS_PER_PARTITION
            || live.saturating_add(self.ended_of(partition)) >= MAX_UNSETTLED_REGIONS
            || self.next_id > IDENTITY_MASK
        {
            return None;
        }
        self.entries.try_reserve(1).ok()?;
        self.ended
            .try_reserve(self.entries.len().saturating_add(1))
            .ok()?;
        let id = RegionId(self.next_id);
        // Within the identity field, checked above: no saturation.
        self.next_id = self.next_id.saturating_add(1);
        Some(id)
    }

    /// Make `region` live under `id`, keeping `kept` with it. `id` is one
    /// [`RegionTable::admit`] took, with no admission since.
    ///
    /// # Errors
    /// `kept`, when `id` was never taken, is already live, or the heap
    /// cannot take the entry.
    pub fn insert(&mut self, id: RegionId, region: Region, kept: K) -> Result<(), K>
    {
        if id.0 == 0 || id.0 >= self.next_id || self.find(id).is_some()
        {
            return Err(kept);
        }
        if self.entries.try_reserve(1).is_err()
            || self
                .ended
                .try_reserve(self.entries.len().saturating_add(1))
                .is_err()
        {
            return Err(kept);
        }
        self.entries.push(Entry { id, region, kept });
        Ok(())
    }

    fn find(&self, id: RegionId) -> Option<&Entry<K>>
    {
        self.entries.iter().find(|e| e.id == id)
    }

    /// The live region `id` names, or `None` once it has left the table.
    #[must_use]
    pub fn get(&self, id: RegionId) -> Option<&Region>
    {
        self.find(id).map(|e| &e.region)
    }

    /// What was kept with the live region `id` names, or `None` once it
    /// has left the table.
    #[must_use]
    pub fn kept(&self, id: RegionId) -> Option<&K>
    {
        self.find(id).map(|e| &e.kept)
    }

    /// Take one live region registered for `partition` from the table, as
    /// [`RegionTable::remove`] does. Returns its identifier, the region and
    /// what was kept with it, or `None` once `partition` holds no live region;
    /// [`Grants::retire`] calls it until `None`.
    pub fn remove_one_of(&mut self, partition: u64) -> Option<(RegionId, Region, K)>
    {
        let at = self
            .entries
            .iter()
            .position(|e| e.region.partition == partition)?;
        let id = self.entries.get(at)?.id;
        let (region, kept) = self.end(at);
        Some((id, region, kept))
    }

    /// Take the live region at `at` from the table and charge it as ended,
    /// its post still to come and its capabilities to be reaped.
    fn end(&mut self, at: usize) -> (Region, K)
    {
        let e = self.entries.swap_remove(at);
        self.ended.push(Ended {
            id: e.id,
            partition: e.region.partition,
            kept: e.kept,
            ends_at_report: e.region.mapping == Mapping::Pending,
            awaits_post: true,
            awaits_reap: true,
        });
        (e.region, e.kept)
    }

    /// Ended regions registered for `partition` and still charged to it.
    #[must_use]
    pub fn ended_of(&self, partition: u64) -> usize
    {
        self.ended
            .iter()
            .filter(|e| e.partition == partition)
            .count()
    }

    /// Live regions registered for `partition`.
    #[must_use]
    pub fn live_of(&self, partition: u64) -> usize
    {
        self.entries
            .iter()
            .filter(|e| e.region.partition == partition)
            .count()
    }

    /// Live regions, over every partition.
    #[must_use]
    pub fn live(&self) -> usize
    {
        self.entries.len()
    }

    /// Regions the driver holds something for, over every partition.
    fn held(&self) -> usize
    {
        self.entries.len().saturating_add(self.ended.len())
    }

    /// Record `mapping`, devmgr's answer for the region `id` names, which was
    /// pending. A report made twice changes nothing the second time and is
    /// answered as the first was.
    pub fn report(&mut self, id: RegionId, mapping: Mapping) -> Report<K>
    {
        if let Some(e) = self.entries.iter_mut().find(|e| e.id == id)
        {
            if e.region.mapping != Mapping::Pending
            {
                return Report::Known;
            }
            e.region.mapping = mapping;
            return Report::Recorded(e.kept);
        }
        if self.ended.iter().any(|e| e.id == id && e.ends_at_report)
        {
            return Report::Ended;
        }
        Report::Known
    }

    /// Take the live region `id` names from the table, returning it and
    /// what was kept with it. `None` when `id` names no live region.
    pub fn remove(&mut self, id: RegionId) -> Option<(Region, K)>
    {
        let at = self.entries.iter().position(|e| e.id == id)?;
        Some(self.end(at))
    }

    /// Apply a sole-reference post carrying `correlator`: end the live
    /// region it names, or record the post of the ended one it names. Every
    /// other value is [`Post::Stale`] too and changes nothing.
    pub fn post(&mut self, correlator: u64) -> Post<K>
    {
        let Some(id) = RegionId::from_correlator(correlator)
        else
        {
            return Post::Stale;
        };
        let ended = self.remove(id);
        let settled = self.settle(id, |e| e.awaits_post = false);
        match (ended, settled)
        {
            (Some((region, kept)), _) => Post::Ended(id, region, kept),
            (None, Some(kept)) => Post::Settled(kept),
            (None, None) => Post::Stale,
        }
    }

    /// The reaper has deleted the capabilities of the ended region `id` names,
    /// but for its liveness cap: the driver holds nothing more for it once its
    /// post is applied too. Returns what was kept with a region that this
    /// settles, whose liveness cap the caller then deletes. A region that is
    /// live, or settled, is left as it is.
    pub fn reaped(&mut self, id: RegionId) -> Option<K>
    {
        self.settle(id, |e| e.awaits_reap = false)
    }

    /// Record `event` on the ended region `id` names, and drop its charge
    /// once nothing of it is left to come, returning what was kept with it.
    fn settle(&mut self, id: RegionId, event: impl Fn(&mut Ended<K>)) -> Option<K>
    {
        let at = self.ended.iter().position(|e| e.id == id)?;
        let ended = self.ended.get_mut(at)?;
        event(ended);
        if ended.awaits_post || ended.awaits_reap
        {
            return None;
        }
        Some(self.ended.swap_remove(at).kept)
    }
}

// ── Sweep queues ───────────────────────────────────────────────────────────

/// Entries and observer nodes of the first sweep queue the driver makes:
/// `event_queue_retype_bytes(64, 64)` is 3688 bytes, within one page of
/// retype.
pub const FIRST_SWEEP_QUEUE: u32 = 64;

/// Sweep queues the driver makes at most, the member capacity of the
/// sweeper's wait set. With each queue twice the last, they hold
/// `64 * (2^8 - 1)` = 16320 bindings awaiting their post; `docs/limits.md`
/// classifies the bound.
pub const MAX_SWEEP_QUEUES: u32 = 8;

/// Where the next region's liveness binding goes
/// ([`SweepQueues::place`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement
{
    /// The queue the key names has a free observer node and room for the
    /// binding's post.
    Queue(u64),
    /// Every queue is full: make one of this many entries and observer
    /// nodes, add it to the sweeper's wait set, and record it
    /// ([`SweepQueues::add`]).
    Grow(u32),
    /// Every queue is full and the driver holds [`MAX_SWEEP_QUEUES`]; the
    /// registration is refused `blk_errors::REGION_LIMIT` until posts drain.
    Full,
}

/// One sweep queue: its key (its capability), its capacity, and the
/// bindings made on it whose post the service loop has not yet applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SweepQueue
{
    key: u64,
    capacity: u32,
    awaiting: u32,
}

/// The event queues the regions' liveness bindings post to
/// (`SYS_CAP_BIND_SOLE_REFERENCE`), which the sweeper thread waits on
/// through a wait set.
///
/// A queue's entries and observer nodes are fixed when the queue is made, so
/// the driver makes queues as registrations need them, each twice the last
/// (to the kernel's `EVENT_QUEUE_MAX_CAPACITY`), from its own memory, and
/// keeps them for its life. A binding awaits from its bind
/// ([`SweepQueues::bound`]) until the service loop has applied its post
/// ([`SweepQueues::posted`]); its node is held until the post and its entry
/// from the post until the sweeper receives it, both within that span. The
/// invariant, host-tested over every interleaving a seeded walk makes: no
/// queue has more bindings awaiting than its capacity, so no bind finds its
/// queue without a node and no post finds it without an entry. Only the
/// service loop's thread touches it.
#[derive(Default)]
pub struct SweepQueues
{
    queues: Vec<SweepQueue>,
}

impl SweepQueues
{
    /// No queue: the first is made at the first registration.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { queues: Vec::new() }
    }

    /// Where the next binding goes: the first queue with room, else the
    /// queue to make.
    #[must_use]
    pub fn place(&self) -> Placement
    {
        if let Some(q) = self.queues.iter().find(|q| q.awaiting < q.capacity)
        {
            return Placement::Queue(q.key);
        }
        if self.queues.len() >= MAX_SWEEP_QUEUES as usize
        {
            return Placement::Full;
        }
        Placement::Grow(self.queues.last().map_or(FIRST_SWEEP_QUEUE, |q| {
            q.capacity
                .saturating_mul(2)
                .min(syscall_abi::EVENT_QUEUE_MAX_CAPACITY)
        }))
    }

    /// Record the queue `key` names, made with `capacity` entries and
    /// observer nodes, with no binding on it, before the driver adds it to
    /// the sweeper's wait set. `false`, recording nothing, when `key` names a queue already,
    /// the driver holds [`MAX_SWEEP_QUEUES`], or the heap cannot grow; the
    /// caller then deletes the queue.
    pub fn add(&mut self, key: u64, capacity: u32) -> bool
    {
        if capacity == 0
            || self.queues.len() >= MAX_SWEEP_QUEUES as usize
            || self.queues.iter().any(|q| q.key == key)
            || self.queues.try_reserve(1).is_err()
        {
            return false;
        }
        self.queues.push(SweepQueue {
            key,
            capacity,
            awaiting: 0,
        });
        true
    }

    /// Drop the record of the queue `key` names, which holds no binding: one
    /// the sweeper's wait set refused after [`SweepQueues::add`]. `false`,
    /// changing nothing, for a key that names no queue or a queue a binding
    /// awaits on.
    pub fn forget(&mut self, key: u64) -> bool
    {
        match self
            .queues
            .iter()
            .position(|q| q.key == key && q.awaiting == 0)
        {
            Some(at) =>
            {
                self.queues.remove(at);
                true
            }
            None => false,
        }
    }

    /// Record a binding made on the queue `key` names, which
    /// [`SweepQueues::place`] returned. `false`, recording nothing, for a
    /// key that names no queue or a queue already full.
    pub fn bound(&mut self, key: u64) -> bool
    {
        match self
            .queues
            .iter_mut()
            .find(|q| q.key == key && q.awaiting < q.capacity)
        {
            Some(q) =>
            {
                // Below `capacity`, checked by the find: no saturation.
                q.awaiting = q.awaiting.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// Record that the service loop applied a post the queue `key` names
    /// delivered. `false`, changing nothing, for a key that names no queue
    /// or a queue with no binding awaiting.
    pub fn posted(&mut self, key: u64) -> bool
    {
        match self
            .queues
            .iter_mut()
            .find(|q| q.key == key && q.awaiting > 0)
        {
            Some(q) =>
            {
                // Above 0, checked by the find: no saturation.
                q.awaiting = q.awaiting.saturating_sub(1);
                true
            }
            None => false,
        }
    }

    /// Bindings awaiting their post, over every queue.
    #[must_use]
    pub fn awaiting(&self) -> u64
    {
        self.queues.iter().map(|q| u64::from(q.awaiting)).sum()
    }
}

// The grants, a retired one until its regions are settled, and the whole-disk
// badge, each at its bound, leave room in the sweep queues: no client's
// registrations can refuse another's.
const _: () = {
    let mut capacity = 0;
    let mut queue = 0;
    while queue < MAX_SWEEP_QUEUES
    {
        capacity += (FIRST_SWEEP_QUEUE as usize) << queue;
        queue += 1;
    }
    assert!((MAX_GRANTS + 1) * MAX_UNSETTLED_REGIONS <= capacity);
};

// ── Grants: partition badges and their regions ─────────────────────────────

/// What a request's badge reaches, as [`Grants::scope`] resolves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope
{
    /// A whole-disk cap: the whole device.
    WholeDisk,
    /// A registered partition grant: its range.
    Partition(PartitionBound),
}

/// Why [`Grants::admit_region`] refused a registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionRefusal
{
    /// The badge reaches nothing: no whole-disk badge, and no partition
    /// badge that stands (`blk_errors::OUT_OF_BOUNDS`).
    NoScope,
    /// The badge's regions are at a bound, the live ones or those with the
    /// ended ones still charged, or the driver cannot pay for the region's
    /// entry (`blk_errors::REGION_LIMIT`).
    Limit,
}

/// How the send of a reply went (`ipc::serve::Reply::undelivered`), for
/// [`Grants::settle_delivery`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery
{
    /// The reply reached its caller, with every cap it carried.
    Delivered,
    /// The reply did not reach its caller: it is gone, or its `CSpace` could
    /// not take the caps, which the send deleted.
    Lost,
}

/// The driver's grants: the partition badges it minted
/// ([`PartitionTable`]) and the regions registered through them and through
/// whole-disk badges ([`RegionTable`]), with the decisions the service loop
/// makes on them (README § Grants and regions).
///
/// A partition badge is registered or retired, and a retired badge never
/// returns: [`Grants::register_partition`] mints a fresh one for every
/// grant. A region belongs to the one badge it was registered through and
/// cannot outlive it. The invariants, which the host tests drive in every
/// order of a retire against requests sent before it:
///
/// - no request carrying a retired badge is served, whenever it was sent:
///   [`Grants::scope`] and [`Grants::admit_region`] refuse it, and a
///   region transfer is served only while its region is live and its badge
///   still scopes ([`Grants::region`]);
/// - a retire leaves no live region of the badge: each leaves the table and
///   is handed to the caller to unmap and reap, and the sole-reference
///   post its release owes names no region;
/// - no badge is minted twice: a retired badge never names a grant again,
///   and a range registered again takes a new badge;
/// - the table holds only grants a delivered cap carries: a grant whose
///   `REGISTER_PARTITION` reply did not reach its caller is retired once the
///   send's outcome is known ([`Grants::settle_delivery`]).
///
/// `K` is what the driver keeps for each region and `E` for each grant, its
/// endpoint. A grant is named by its identity: its partition badge
/// (`blk_labels::partition_badge`) and its grant badge
/// (`blk_labels::grant_badge`) are over that identity.
pub struct Grants<K, E>
{
    partitions: PartitionTable<E>,
    regions: RegionTable<K>,
    /// The identity of the grant whose caps the reply in flight carries
    /// ([`Grants::await_delivery`]), until the send's outcome settles it.
    unsettled: Option<u64>,
}

impl<K: Copy, E> Default for Grants<K, E>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<K: Copy, E> Grants<K, E>
{
    /// No grant and no region.
    #[must_use]
    pub fn new() -> Self
    {
        Self {
            partitions: PartitionTable::new(),
            regions: RegionTable::new(),
            unsettled: None,
        }
    }

    /// `REGISTER_PARTITION`: grant `[base_lba, base_lba + length_lba)` under
    /// a fresh identity, which it returns, keeping `endpoint` with the grant
    /// ([`PartitionTable::register`]).
    ///
    /// # Errors
    /// `endpoint`, when the grant cannot be made.
    pub fn register_partition(
        &mut self,
        base_lba: u64,
        length_lba: u64,
        endpoint: E,
    ) -> Result<u64, E>
    {
        self.partitions.register(base_lba, length_lba, endpoint)
    }

    /// What was kept with the live grant whose partition badge `badge` is.
    #[must_use]
    pub fn endpoint(&self, badge: u64) -> Option<&E>
    {
        self.partitions.find(badge).map(|(_, endpoint)| endpoint)
    }

    /// The reply just set carries the only caps of the grant `identity`, so
    /// the grant stands only if that reply is delivered: the next
    /// [`Grants::settle_delivery`] keeps or retires it. One reply is in flight
    /// at a time, so one grant waits at most.
    pub fn await_delivery(&mut self, identity: u64)
    {
        debug_assert!(
            self.unsettled.is_none(),
            "a reply's outcome is settled before the next turn's reply is set"
        );
        self.unsettled = Some(identity);
    }

    /// After a send of the service loop's reply: keep the grant
    /// [`Grants::await_delivery`] marked when the reply was delivered, and
    /// retire it when it was [`Delivery::Lost`], since no cap carries its badge and no
    /// `BLK_RETIRE_PARTITION` can name it. Returns the partition badge of the
    /// grant retired and what was kept with it, for the caller to end; `None` when the
    /// grant was kept or none waited. Nothing waits afterwards.
    ///
    /// No region was registered through the retired badge: a registration is
    /// a request sent on a cap carrying it, and none was delivered.
    pub fn settle_delivery(&mut self, outcome: Delivery) -> Option<(u64, E)>
    {
        let identity = self.unsettled.take()?;
        if outcome == Delivery::Delivered
        {
            return None;
        }
        let endpoint = self.retire(identity, |_, _, _| {
            debug_assert!(false, "an undelivered grant has no region");
        })?;
        Some((blk_labels::partition_badge(identity)?, endpoint))
    }

    /// What a request carrying `badge` reaches; `None` for every badge
    /// that reaches nothing, a retired partition badge among them.
    #[must_use]
    pub fn scope(&self, badge: u64) -> Option<Scope>
    {
        if blk_labels::is_whole_disk(badge)
        {
            return Some(Scope::WholeDisk);
        }
        self.partitions.lookup(badge).map(Scope::Partition)
    }

    /// Retire the partition grant `identity` names: remove its badge, so no
    /// later request carrying it is served, and end every live region
    /// registered through it, each handed to `release` to unmap and to
    /// have its capabilities reaped. Returns what was kept with the grant, for
    /// the caller to end; the grant counts against [`MAX_GRANTS`] until
    /// [`Grants::grant_reaped`] and until its regions are settled. `None`,
    /// changing nothing, when `identity` names no live grant.
    pub fn retire(
        &mut self,
        identity: u64,
        mut release: impl FnMut(RegionId, Region, K),
    ) -> Option<E>
    {
        let badge = blk_labels::partition_badge(identity)?;
        let endpoint = self.partitions.remove(badge)?;
        while let Some((id, region, kept)) = self.regions.remove_one_of(badge)
        {
            release(id, region, kept);
        }
        Some(endpoint)
    }

    /// The reaper has deleted the endpoint of the retired grant whose partition
    /// badge `badge` is.
    pub fn grant_reaped(&mut self, badge: u64)
    {
        if let Some(grant) = self
            .partitions
            .retired
            .iter_mut()
            .find(|grant| grant.badge == badge)
        {
            grant.reaped = true;
        }
        self.settle_grants();
    }

    /// Count the retired grants no more of which the endpoint is gone and every
    /// region settled.
    fn settle_grants(&mut self)
    {
        let regions = &self.regions;
        self.partitions
            .retired
            .retain(|grant| !grant.reaped || regions.ended_of(grant.badge) != 0);
    }

    /// The grants and regions the driver holds something for, each of which puts
    /// one job in the [`JobQueue`] at a time at most.
    #[must_use]
    pub fn held(&self) -> usize
    {
        self.partitions.held().saturating_add(self.regions.held())
    }

    /// Take the identifier of a region registered through `badge`, which it
    /// counts against, with the room for its entry ([`RegionTable::admit`]).
    ///
    /// # Errors
    /// [`RegionRefusal`]: the badge reaches nothing, or its bound is reached
    /// or the region's entry cannot be paid for.
    pub fn admit_region(&mut self, badge: u64) -> Result<RegionId, RegionRefusal>
    {
        self.scope(badge).ok_or(RegionRefusal::NoScope)?;
        self.regions.admit(badge).ok_or(RegionRefusal::Limit)
    }

    /// Make `region` live under `id` ([`RegionTable::insert`]), `id` one
    /// [`Grants::admit_region`] took, with no admission since.
    ///
    /// # Errors
    /// `kept`, when `id` was not taken or is already live.
    pub fn insert_region(&mut self, id: RegionId, region: Region, kept: K) -> Result<(), K>
    {
        self.regions.insert(id, region, kept)
    }

    /// The live region `id` names and what was kept with it, while the badge
    /// it was registered through still scopes; `None` otherwise.
    #[must_use]
    pub fn region(&self, id: RegionId) -> Option<(&Region, &K)>
    {
        let region = self.regions.get(id)?;
        self.scope(region.partition)?;
        Some((region, self.regions.kept(id)?))
    }

    /// Unregister the live region `id` names ([`RegionTable::remove`]).
    pub fn remove_region(&mut self, id: RegionId) -> Option<(Region, K)>
    {
        self.regions.remove(id)
    }

    /// Record devmgr's answer for a region ([`RegionTable::report`]).
    pub fn report(&mut self, id: RegionId, mapping: Mapping) -> Report<K>
    {
        self.regions.report(id, mapping)
    }

    /// Apply a sole-reference post ([`RegionTable::post`]).
    pub fn post(&mut self, correlator: u64) -> Post<K>
    {
        let post = self.regions.post(correlator);
        self.settle_grants();
        post
    }

    /// The reaper has ended the capabilities of the region `id` names
    /// ([`RegionTable::reaped`]).
    pub fn reaped(&mut self, id: RegionId) -> Option<K>
    {
        let settled = self.regions.reaped(id);
        self.settle_grants();
        settled
    }

    /// Live regions registered through `badge`.
    #[must_use]
    pub fn regions_of(&self, badge: u64) -> usize
    {
        self.regions.live_of(badge)
    }
}

/// How a submitted block request ended, as the driver observed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoOutcome
{
    /// The device completed the request and wrote `status` into the
    /// status byte.
    Completed
    {
        /// The status byte the device wrote.
        status: u8,
    },
    /// The descriptor chain could not be queued; the device never saw the
    /// request.
    NotQueued,
    /// The device did not complete the request within the timeout, or
    /// published a completion the virtqueue refused or that names another
    /// chain. The request may still be in flight, so the device may still
    /// access the request's data buffer.
    Lost,
}

impl IoOutcome
{
    /// The reply label for this outcome.
    ///
    /// A completion maps its status byte explicitly: `VIRTIO_BLK_S_OK` to
    /// `SUCCESS`, `VIRTIO_BLK_S_IOERR` to `DEVICE_STATUS_IOERR`,
    /// `VIRTIO_BLK_S_UNSUPP` to `DEVICE_STATUS_UNSUPP`. Every other outcome,
    /// a status byte outside the spec's set included, is `DEVICE_FAULT`; the
    /// raw byte is never forwarded, so it cannot alias another code.
    #[must_use]
    pub fn reply_label(self) -> u64
    {
        match self
        {
            IoOutcome::Completed {
                status: VIRTIO_BLK_S_OK,
            } => blk_errors::SUCCESS,
            IoOutcome::Completed {
                status: VIRTIO_BLK_S_IOERR,
            } => blk_errors::DEVICE_STATUS_IOERR,
            IoOutcome::Completed {
                status: VIRTIO_BLK_S_UNSUPP,
            } => blk_errors::DEVICE_STATUS_UNSUPP,
            IoOutcome::Completed { .. } | IoOutcome::NotQueued | IoOutcome::Lost =>
            {
                blk_errors::DEVICE_FAULT
            }
        }
    }
}

/// A request that takes this long or longer, from its submission to the
/// device to its completion, or to the bound for a lost one, is logged with
/// where the time went ([`RequestTiming`]).
///
/// A fifth of vfsd's `FS_UNMOUNT_TIMEOUT_MS` (5 s,
/// `services/vfsd/src/main.rs`), the tightest bound a client puts on a call
/// that waits on a filesystem driver and so on this driver: a filesystem
/// request makes several block calls, so one block request this slow already
/// spends a fifth of that bound. A request takes milliseconds otherwise, so
/// the line is quiet unless a layer of the request path stalls. A diagnostic
/// bound that bounds no capacity: it decides only which requests are logged.
pub const SLOW_REQUEST: Duration = Duration::from_secs(1);

/// How long one completion wait lasts at most: the request path checks the
/// used ring at least this often while a request is in flight, whether or not
/// an interrupt signals it.
///
/// The checks are what tell a device that completes late from a completion
/// no interrupt signalled ([`SlowCause`]), and they find the second within
/// one check, which the slow-request line then names. Equal to
/// [`SLOW_REQUEST`], so a request that needs a check past its first wait is
/// one the line logs anyway, and a request the device completes in
/// milliseconds makes no check beyond the poll after its interrupt. A tuning
/// value that bounds no capacity: it decides how late a completion with no
/// interrupt is found, against one wake-up per second of a request in flight.
pub const COMPLETION_CHECK: Duration = Duration::from_secs(1);

/// How long, in milliseconds, the request path waits for the interrupt of a
/// completion a check found with no interrupt relayed, before it reads the
/// request as one no interrupt signalled ([`SlowCause::Interrupt`]).
///
/// The device publishes a completion before it signals it, so a check can
/// find a completion whose interrupt is microseconds away; the wait keeps
/// that race from reading as a lost interrupt. It runs only on a request a
/// check found, which has already waited [`COMPLETION_CHECK`]. A tuning value
/// that bounds no capacity.
pub const RELAY_GRACE_MS: u64 = 50;

/// A request still in flight this long after its submission is logged while
/// it lasts, once, at the first check at or past this time, so at most one
/// [`COMPLETION_CHECK`] later. A boot log so names a stalled request before a
/// client's bound ends a call waiting on it when more than this time and one
/// check is left of that bound at the request's submission. A client's bound
/// starts at its call, before the submission, and earlier block calls of the
/// same call spend part of it: vfsd's 10 s bound on a request's calls that
/// fall through to the root filesystem (`FALLTHROUGH_TIMEOUT_MS`,
/// `services/vfsd/src/deadline.rs`) leaves four seconds for them, the usual
/// case and not a guarantee.
///
/// Equal to vfsd's `FS_UNMOUNT_TIMEOUT_MS` (5 s), the tightest bound a client
/// puts on a call that waits on a filesystem driver and so on this driver.
/// That bound starts before the filesystem driver submits its request, so it
/// ends the call first and the line follows it. A diagnostic bound that bounds
/// no capacity: it decides only when the line is written.
pub const STALLED_REQUEST: Duration = Duration::from_secs(5);

/// What ended the last completion wait before the poll that found a
/// request's completion, or before the request's bound ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionWake
{
    /// No wait: the first poll after the submission found the completion.
    FirstPoll,
    /// The completion notification was signalled: the interrupt-service
    /// thread relayed an interrupt.
    Interrupt,
    /// The wait ran to its bound with no signal.
    WaitEnd,
    /// The wait failed on the cap path.
    WaitFailed,
}

impl fmt::Display for CompletionWake
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.write_str(match self
        {
            CompletionWake::FirstPoll => "first-poll",
            CompletionWake::Interrupt => "interrupt",
            CompletionWake::WaitEnd => "wait-end",
            CompletionWake::WaitFailed => "wait-failed",
        })
    }
}

/// Where a slow request's time went, read from its [`WaitTrace`]: the layer
/// between the submission and the request path's find of the completion that
/// held it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlowCause
{
    /// The device: the used ring held no completion at the last check before
    /// the one that found it, and the interrupt that signalled it reached the
    /// request path promptly; or no completion came within the bound.
    Device,
    /// The interrupt: a check found the completion with no interrupt relayed
    /// for it by the interrupt-service thread, even after
    /// [`RELAY_GRACE_MS`]. The interrupt did not reach the driver's
    /// interrupt-service thread, or that thread did not run; the request
    /// path's check recovered the completion.
    Interrupt,
    /// The request path's own wake: the interrupt was relayed for at least
    /// half the request's time before the request path found the completion,
    /// or the request path went unchecked, past its [`COMPLETION_CHECK`], for
    /// at least half of it.
    Wake,
}

impl fmt::Display for SlowCause
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.write_str(match self
        {
            SlowCause::Device => "device",
            SlowCause::Interrupt => "interrupt",
            SlowCause::Wake => "wake",
        })
    }
}

/// The completion waits and used-ring checks of one request, each time
/// measured from its submission: how many waits it made and what ended the
/// last of them, the last check that found the ring empty, the check that
/// found the completion, the interrupt relayed for it, and the longest
/// interval between two checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitTrace
{
    /// Completion waits made.
    pub waits: u32,
    /// What ended the last one ([`CompletionWake::FirstPoll`] before any).
    pub last: CompletionWake,
    /// The last check that found no completion.
    pub empty_at: Option<Duration>,
    /// The check that found the completion, `None` while none has.
    pub found_at: Option<Duration>,
    /// When the interrupt-service thread relayed the interrupt of the
    /// completion: a relay after the check before the one that found it, or in
    /// the grace after that one ([`RELAY_GRACE_MS`]).
    pub relay_at: Option<Duration>,
    /// The longest interval between two checks, the submission counting as
    /// the first.
    pub longest_gap: Duration,
    /// The latest check, from which the next one's interval is measured.
    last_check: Duration,
    /// The check before the one that found the completion: a relay before it
    /// signalled an earlier wake, not this completion.
    before_found: Duration,
}

impl Default for WaitTrace
{
    fn default() -> Self
    {
        Self {
            waits: 0,
            last: CompletionWake::FirstPoll,
            empty_at: None,
            found_at: None,
            relay_at: None,
            longest_gap: Duration::ZERO,
            last_check: Duration::ZERO,
            before_found: Duration::ZERO,
        }
    }
}

impl WaitTrace
{
    /// Record one completion wait's result as `SYS_NOTIFICATION_WAIT` with a
    /// timeout returns it: `Ok(0)` when the bound passed (a send carries at
    /// least one bit), `Ok(bits)` when the notification was signalled, `Err`
    /// when the wait failed.
    pub fn record(&mut self, result: Result<u64, i64>)
    {
        self.waits = self.waits.saturating_add(1);
        self.last = match result
        {
            Ok(0) => CompletionWake::WaitEnd,
            Ok(_) => CompletionWake::Interrupt,
            Err(_) => CompletionWake::WaitFailed,
        };
    }

    /// Record a check of the used ring at `at` that found no completion.
    pub fn empty(&mut self, at: Duration)
    {
        self.checked(at);
        self.empty_at = Some(at);
    }

    /// Record the check of the used ring at `at` that found the completion,
    /// and `relay`, the latest interrupt the interrupt-service thread
    /// relayed since the submission, read at the check. A relay counts for
    /// the completion only when it came after the check before this one: an
    /// earlier relay signalled a wake that found nothing.
    pub fn found(&mut self, at: Duration, relay: Option<Duration>)
    {
        let before = self.checked(at);
        self.found_at = Some(at);
        self.before_found = before;
        self.relay_at = relay.filter(|&r| r > before);
    }

    /// Note a check at `at` for the longest interval between checks, and
    /// return the check before it.
    fn checked(&mut self, at: Duration) -> Duration
    {
        let before = self.last_check;
        self.longest_gap = self.longest_gap.max(at.saturating_sub(before));
        self.last_check = at;
        before
    }

    /// Whether the completion was found by a check after a wait with no
    /// interrupt relayed for it, so the request path waits
    /// [`RELAY_GRACE_MS`] for one before the trace is read.
    #[must_use]
    pub fn awaits_relay(&self) -> bool
    {
        self.found_at.is_some() && self.relay_at.is_none() && self.waits > 0
    }

    /// Record `relay`, the latest relay read after the grace wait, when it
    /// came after the check before the one that found the completion.
    pub fn late_relay(&mut self, relay: Option<Duration>)
    {
        if self.relay_at.is_none()
        {
            self.relay_at = relay.filter(|&r| r > self.before_found);
        }
    }

    /// Where the request's time went (see [`SlowCause`]). The request's time
    /// is to the check that found the completion, or to the last check for a
    /// request no check found.
    #[must_use]
    pub fn cause(&self) -> SlowCause
    {
        let total = self.found_at.unwrap_or(self.last_check);
        let unchecked = self.longest_gap.saturating_sub(COMPLETION_CHECK);
        if !unchecked.is_zero() && unchecked.saturating_mul(2) >= total
        {
            return SlowCause::Wake;
        }
        match (self.found_at, self.relay_at)
        {
            (Some(_), None) if self.waits > 0 => SlowCause::Interrupt,
            (Some(found), Some(relay))
                if found.saturating_sub(relay).saturating_mul(2) >= found =>
            {
                SlowCause::Wake
            }
            _ => SlowCause::Device,
        }
    }
}

/// Where one request's time went: the device's work from the submission to
/// the completion (or to the bound, for a lost request), and the completion
/// waits and checks made in it. No transfer maps anything, so the device wait
/// is the whole of it; a lost request's device reset follows it and logs its
/// own line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestTiming
{
    /// From the submission to the poll that ended the request.
    pub device: Duration,
    /// The completion waits and checks made during `device`.
    pub waits: WaitTrace,
}

impl RequestTiming
{
    /// Whether the request is logged: it took [`SLOW_REQUEST`] or longer, or a
    /// check recovered its completion with no interrupt
    /// ([`SlowCause::Interrupt`]), which is logged whatever its time, so a
    /// lost interrupt is never recovered silently.
    #[must_use]
    pub fn is_slow(&self) -> bool
    {
        self.device >= SLOW_REQUEST || self.waits.cause() == SlowCause::Interrupt
    }
}

/// A time of a [`WaitTrace`] as a log value: milliseconds with the unit, or
/// `none`.
struct Millis(Option<Duration>);

impl fmt::Display for Millis
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self.0
        {
            Some(d) => write!(f, "{} ms", d.as_millis()),
            None => f.write_str("none"),
        }
    }
}

impl fmt::Display for RequestTiming
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        write!(
            f,
            "time={} ms completion={} waits={} cause={} empty_at={} relay_at={} max_gap={} ms",
            self.device.as_millis(),
            self.waits.last,
            self.waits.waits,
            self.waits.cause(),
            Millis(self.waits.empty_at),
            Millis(self.waits.relay_at),
            self.waits.longest_gap.as_millis(),
        )
    }
}

/// How long, in milliseconds, the next completion wait of a request lasts
/// once `elapsed` of its `timeout` has passed: what is left of the
/// timeout, rounded up, so the waits never end before the bound, and at most
/// `check` ([`COMPLETION_CHECK`]), so the used ring is checked that often.
/// Never 0, which waits with no bound, nor `u64::MAX`, which only tries once
/// (`SYS_NOTIFICATION_WAIT`'s sentinels). `None` once the bound has passed.
#[must_use]
pub fn completion_wait_ms(
    timeout: core::time::Duration,
    check: core::time::Duration,
    elapsed: core::time::Duration,
) -> Option<u64>
{
    let left = timeout.checked_sub(elapsed).filter(|d| !d.is_zero())?;
    let ms = left.min(check).as_nanos().div_ceil(1_000_000);
    Some(u64::try_from(ms).unwrap_or(u64::MAX).clamp(1, u64::MAX - 1))
}

#[cfg(test)]
mod tests
{
    #[test]
    fn a_wait_trace_names_what_ended_the_last_wait_and_counts_the_waits()
    {
        let mut trace = WaitTrace::default();
        assert_eq!(trace.last, CompletionWake::FirstPoll);
        trace.record(Ok(0));
        assert_eq!((trace.waits, trace.last), (1, CompletionWake::WaitEnd));
        trace.record(Ok(1));
        assert_eq!((trace.waits, trace.last), (2, CompletionWake::Interrupt));
        trace.record(Err(-3));
        assert_eq!((trace.waits, trace.last), (3, CompletionWake::WaitFailed));
    }

    #[test]
    fn a_request_is_slow_once_its_device_wait_reaches_the_bound()
    {
        use core::time::Duration;
        let timing = |device| RequestTiming {
            device,
            waits: WaitTrace::default(),
        };
        let just_under = SLOW_REQUEST
            .checked_sub(Duration::from_micros(1))
            .expect("SLOW_REQUEST is above 1 us");
        assert!(!timing(just_under).is_slow());
        assert!(timing(SLOW_REQUEST).is_slow());
    }

    // Defect caught: a slow-request line whose timing fields are not each
    // a `key=value` pair (docs/coding-standards.md § Log Messages), so a
    // search for `completion=interrupt` or `cause=device` finds no instance.
    #[test]
    fn a_request_timing_reads_as_key_value_pairs()
    {
        use core::time::Duration;
        let ms = Duration::from_millis;
        let mut waits = WaitTrace::default();
        waits.empty(Duration::ZERO);
        waits.record(Ok(1));
        waits.found(ms(1204), Some(ms(1203)));
        let timing = RequestTiming {
            device: ms(1204),
            waits,
        };
        assert_eq!(
            timing.to_string(),
            "time=1204 ms completion=interrupt waits=1 cause=device empty_at=0 ms \
             relay_at=1203 ms max_gap=1204 ms"
        );
        let timing = RequestTiming {
            device: ms(5),
            waits: WaitTrace::default(),
        };
        assert_eq!(
            timing.to_string(),
            "time=5 ms completion=first-poll waits=0 cause=device empty_at=none \
             relay_at=none max_gap=0 ms"
        );
    }

    /// A trace of a request checked every second from the submission, the
    /// ring empty at each check before `found`, which finds it after a wait
    /// that `last` ended, with `relay` the latest relay read at that check.
    fn trace(found: u64, last: Result<u64, i64>, relay: Option<u64>) -> WaitTrace
    {
        let ms = core::time::Duration::from_millis;
        let mut trace = WaitTrace::default();
        let mut at = 0;
        while at + 1000 < found
        {
            trace.empty(ms(at));
            trace.record(Ok(0));
            at += 1000;
        }
        trace.empty(ms(at));
        trace.record(last);
        trace.found(ms(found), relay.map(ms));
        trace
    }

    // The CI stall of #2068 read as a device that completes late: the ring
    // was empty at every check, and the interrupt woke the request path at
    // once.
    #[test]
    fn a_completion_signalled_at_once_after_empty_checks_is_the_devices()
    {
        let late = trace(35_279, Ok(1), Some(35_278));
        assert_eq!(late.cause(), SlowCause::Device);
        assert_eq!(late.empty_at, Some(core::time::Duration::from_secs(35)));
        // A request no check found within its bound is the device's too.
        let mut lost = WaitTrace::default();
        for s in 0..=50
        {
            lost.empty(core::time::Duration::from_secs(s));
            lost.record(Ok(0));
        }
        assert_eq!(lost.cause(), SlowCause::Device);
    }

    // Defect caught: a completion no interrupt signalled, found by the
    // request path's own check, logged as the device's, hiding the lost
    // interrupt the check recovered.
    #[test]
    fn a_completion_a_check_found_with_no_relay_is_the_interrupts()
    {
        let mut recovered = trace(2_000, Ok(0), None);
        assert!(recovered.awaits_relay());
        // The grace wait saw no relay either.
        recovered.late_relay(None);
        assert_eq!(recovered.cause(), SlowCause::Interrupt);
        assert_eq!(recovered.last, CompletionWake::WaitEnd);
        // Logged even when its wait ended early of the slow-request bound.
        let early = RequestTiming {
            device: core::time::Duration::from_millis(990),
            waits: recovered,
        };
        assert!(early.is_slow());
        let quick = RequestTiming {
            device: core::time::Duration::from_millis(990),
            waits: trace(990, Ok(1), Some(989)),
        };
        assert!(!quick.is_slow());
    }

    // A relay that lands in the grace after the check that found the
    // completion is the race of the check with the interrupt, not a lost one.
    #[test]
    fn a_relay_in_the_grace_wait_is_the_completions_own()
    {
        let mut raced = trace(2_000, Ok(0), None);
        raced.late_relay(Some(core::time::Duration::from_millis(2_001)));
        assert!(!raced.awaits_relay());
        assert_eq!(raced.cause(), SlowCause::Device);
        // A relay from before the check before the find signalled an earlier
        // wake, not this completion.
        let mut stale = trace(3_000, Ok(0), None);
        stale.late_relay(Some(core::time::Duration::from_millis(1_500)));
        assert_eq!(stale.cause(), SlowCause::Interrupt);
    }

    // An interrupt relayed long before the request path found the completion:
    // the request path's wake was late.
    #[test]
    fn a_relay_most_of_the_request_before_the_find_is_a_late_wake()
    {
        let ms = core::time::Duration::from_millis;
        let mut late_wake = WaitTrace::default();
        late_wake.empty(ms(0));
        late_wake.record(Ok(1));
        late_wake.found(ms(1_000), Some(ms(100)));
        assert_eq!(late_wake.cause(), SlowCause::Wake);
        // A relay in the second half of the request is the device's time.
        let mut device = WaitTrace::default();
        device.empty(ms(0));
        device.record(Ok(1));
        device.found(ms(1_000), Some(ms(600)));
        assert_eq!(device.cause(), SlowCause::Device);
    }

    // The request path not run: an interval between two checks far past the
    // check period, for most of the request.
    #[test]
    fn a_request_path_left_unchecked_for_most_of_the_request_is_a_late_wake()
    {
        let ms = core::time::Duration::from_millis;
        let mut unrun = WaitTrace::default();
        unrun.empty(ms(0));
        unrun.record(Ok(0));
        unrun.found(ms(35_000), Some(ms(34_999)));
        assert_eq!(unrun.longest_gap, ms(35_000));
        assert_eq!(unrun.cause(), SlowCause::Wake);
        // A gap of one check period is the request path running as it should.
        assert_eq!(trace(35_279, Ok(1), Some(35_278)).longest_gap, ms(1_000));
    }

    #[test]
    fn a_completion_wait_lasts_what_is_left_of_the_bound_at_most_one_check()
    {
        use core::time::Duration;
        let bound = Duration::from_secs(50);
        let check = COMPLETION_CHECK;
        assert_eq!(
            completion_wait_ms(bound, check, Duration::ZERO),
            Some(1_000)
        );
        assert_eq!(
            completion_wait_ms(bound, Duration::from_secs(60), Duration::ZERO),
            Some(50_000)
        );
        assert_eq!(
            completion_wait_ms(bound, check, Duration::from_millis(49_990)),
            Some(10)
        );
        // A partial millisecond rounds up, so the waits reach the bound.
        assert_eq!(
            completion_wait_ms(bound, check, Duration::from_micros(49_999_500)),
            Some(1)
        );
        assert_eq!(completion_wait_ms(bound, check, bound), None);
        assert_eq!(
            completion_wait_ms(bound, check, Duration::from_secs(60)),
            None
        );
    }

    use super::*;

    fn geometry(block_size: u32) -> Geometry
    {
        Geometry::new(1 << 20, Some(block_size)).expect("supported block size")
    }

    #[test]
    fn transfer_len_rejects_zero_overflowing_and_oversized_counts()
    {
        let g = geometry(512);
        assert_eq!(g.transfer_len(0), None);
        // 2^55 * 512 overflows u64: a bare multiply aborts the driver in a
        // dev build and wraps to 0 in release.
        assert_eq!(g.transfer_len(1 << 55), None);
        assert_eq!(g.transfer_len(u64::MAX), None);
        // One block past the u32 descriptor-length bound.
        assert_eq!(g.transfer_len(u64::from(u32::MAX) / 512 + 1), None);
    }

    #[test]
    fn transfer_len_counts_logical_blocks_up_to_the_descriptor_bound()
    {
        assert_eq!(geometry(512).transfer_len(1), Some(512));
        let g = geometry(4096);
        assert_eq!(g.transfer_len(1), Some(4096));
        let max = u64::from(u32::MAX) / 4096;
        assert_eq!(g.transfer_len(max).map(u64::from), Some(max * 4096));
        assert_eq!(g.transfer_len(max + 1), None);
    }

    #[test]
    fn geometry_without_the_feature_is_512_byte_blocks_over_the_sector_capacity()
    {
        let g = Geometry::new(1000, None).expect("default block size");
        assert_eq!((g.block_size, g.capacity), (512, 1000));
        assert_eq!(g.device_sector(7), Some(7));
    }

    #[test]
    fn geometry_of_a_4kn_device_counts_and_addresses_4096_byte_blocks()
    {
        // 1001 sectors hold 125 whole 4 KiB blocks; the partial tail block
        // is not addressable.
        let g = Geometry::new(1001, Some(4096)).expect("4Kn");
        assert_eq!((g.block_size, g.capacity), (4096, 125));
        // LBA 1, where a GPT header sits, is VirtIO sector 8.
        assert_eq!(g.device_sector(1), Some(8));
        // An LBA whose sector would wrap past u64 has none.
        assert_eq!(g.device_sector(u64::MAX / 8 + 1), None);
        assert_eq!(g.device_sector(u64::MAX / 8), Some(u64::MAX / 8 * 8));
    }

    #[test]
    fn geometry_refuses_block_sizes_the_driver_cannot_serve()
    {
        for bad in [0, 256, 1536, 8192]
        {
            assert_eq!(Geometry::new(1000, Some(bad)), None, "block size {bad}");
        }
    }

    // Defect caught: a second grant of a range sharing the first's badge, so
    // retiring one grant would cut off the other, or a retired badge minted
    // again for a later grant, reaching its holder's late requests.
    #[test]
    fn every_registration_is_a_fresh_badge_and_a_removed_one_names_nothing()
    {
        let mut t = PartitionTable::new();
        let a = t.register(2048, 100, 'a').expect("fresh range");
        let b = t.register(2048, 100, 'b').expect("the same range again");
        assert_ne!(a, b);
        assert_eq!(t.entries.len(), 2);
        assert_eq!(
            t.lookup(a),
            Some(PartitionBound {
                badge: a,
                base_lba: 2048,
                length_lba: 100
            })
        );
        assert_eq!(t.remove(a), Some('a'));
        assert_eq!(t.remove(a), None);
        assert_eq!(t.lookup(a), None);
        assert!(t.lookup(b).is_some());
        let c = t
            .register(2048, 100, 'c')
            .expect("the range after its retire");
        assert!(c != a && c != b);
        assert_eq!(t.entries.len(), 2);
    }

    #[test]
    fn partition_table_refuses_empty_ranges_and_never_names_badge_zero()
    {
        let mut t = PartitionTable::new();
        assert_eq!(t.register(10, 0, 'e'), Err('e'));
        assert_eq!(t.lookup(0), None);
        let a = t.register(10, 1, 'e').expect("fresh range");
        assert_ne!(a, 0);
        assert_eq!(t.lookup(a + 1), None);
    }

    // Defect caught: a partition badge minted past the identity field (into
    // the rights or kind), or over devmgr's reserved identity.
    #[test]
    fn partition_badges_stop_at_the_identity_field()
    {
        let mut t = PartitionTable::new();
        let first = t.register(0, 1, 'e').expect("first fresh badge");
        assert_eq!(
            ipc::badge::Badge::from_raw(first).identity(),
            ipc::devmgr_labels::DRIVER_CLIENT_IDENTITY + 1
        );
        t.next_identity = ipc::badge::IDENTITY_MASK;
        let last = t.register(0, 1, 'e').expect("last fresh badge");
        assert_eq!(last, ipc::badge::IDENTITY_MASK);
        assert_eq!(t.register(1, 1, 'e'), Err('e'));
        assert_eq!(t.register(0, 1, 'e'), Err('e'));
        assert!(t.lookup(last).is_some());
    }

    #[test]
    fn reply_label_maps_spec_status_bytes_to_their_blk_errors()
    {
        let completed = |status| IoOutcome::Completed { status }.reply_label();
        assert_eq!(completed(VIRTIO_BLK_S_OK), blk_errors::SUCCESS);
        assert_eq!(
            completed(VIRTIO_BLK_S_IOERR),
            blk_errors::DEVICE_STATUS_IOERR
        );
        assert_eq!(
            completed(VIRTIO_BLK_S_UNSUPP),
            blk_errors::DEVICE_STATUS_UNSUPP
        );
    }

    #[test]
    fn reply_label_is_device_fault_for_every_other_outcome()
    {
        // 0xFF is the driver's not-completed sentinel, which is no
        // `blk_errors` code.
        for outcome in [
            IoOutcome::Completed { status: 0xFF },
            IoOutcome::Completed { status: 3 },
            IoOutcome::NotQueued,
            IoOutcome::Lost,
        ]
        {
            assert_eq!(outcome.reply_label(), blk_errors::DEVICE_FAULT);
        }
    }

    fn region(partition: u64) -> Region
    {
        Region {
            partition,
            mapping: Mapping::At(0x10_0000),
            len: 0x1_0000,
            access: RegionAccess::DeviceReadsWrites,
        }
    }

    /// A region devmgr has not answered for.
    fn pending(partition: u64) -> Region
    {
        Region {
            mapping: Mapping::Pending,
            ..region(partition)
        }
    }

    /// The registration the service loop reads from a badge its gate admits
    /// for a region label.
    fn region_of(badge: u64) -> Option<RegionId>
    {
        let admitted = blk_labels::TABLE
            .admit(blk_labels::BLK_READ_REGION, badge, 3, 0)
            .ok()?;
        RegionId::from_correlator(admitted.badge.identity)
    }

    // Defect caught: a region cap whose requests reach another registration,
    // the largest identifier included, or a badge of another minter's that
    // reaches one.
    #[test]
    fn a_region_badge_names_its_registration_alone()
    {
        for id in [RegionId(7), RegionId(IDENTITY_MASK)]
        {
            assert_eq!(region_of(id.badge()), Some(id));
            assert_eq!(RegionId::from_correlator(id.correlator()), Some(id));
        }
        assert_ne!(RegionId(7).badge(), RegionId(8).badge());
        for badge in [
            0,
            blk_labels::region_badge(0).unwrap(),
            blk_labels::partition_badge(7).unwrap(),
            ipc::devmgr_labels::driver_badge(blk_labels::MOUNT_AUTHORITY),
            SWEEPER_BADGE,
        ]
        {
            assert_eq!(region_of(badge), None, "badge {badge:#x}");
        }
    }

    #[test]
    fn a_correlator_no_registration_takes_names_no_region()
    {
        for c in [0, IDENTITY_MASK + 1, u64::MAX]
        {
            assert_eq!(RegionId::from_correlator(c), None, "{c:#x}");
        }
    }

    // Defect caught: a grant's range, or the whole disk, reached on a badge
    // that carries neither: a wider client badge without the mount right, or
    // one of another kind over a live grant's identity.
    #[test]
    fn a_badge_scopes_by_the_mount_right_or_its_grant()
    {
        use ipc::badge::Kind;
        let mut g: Grants<(), ()> = Grants::new();
        let grant = g.register_partition(8, 4, ()).expect("grant");
        let whole = ipc::devmgr_labels::driver_badge(blk_labels::MOUNT_AUTHORITY);
        assert_eq!(g.scope(whole), Some(Scope::WholeDisk));
        assert!(matches!(g.scope(grant), Some(Scope::Partition(_))));
        let identity = Badge::from_raw(grant).identity();
        for badge in [
            0,
            SWEEPER_BADGE,
            ipc::devmgr_labels::driver_badge(Rights::NONE),
            blk_labels::region_badge(identity).unwrap(),
            Badge::new(Kind::CLIENT, Rights::bit::<1>(), identity)
                .unwrap()
                .raw(),
            Badge::new(blk_labels::REGION, blk_labels::MOUNT_AUTHORITY, identity)
                .unwrap()
                .raw(),
        ]
        {
            assert_eq!(g.scope(badge), None, "badge {badge:#x}");
        }
    }

    // Defect caught: a client's request served as the sweeper's, which would
    // end another client's region, or the sweeper's refused.
    #[test]
    fn the_drivers_own_labels_are_served_on_its_own_badges_alone()
    {
        use ipc::gate::Refusal;
        for (label, own, op, words) in [
            (SWEEP, SWEEPER_BADGE, OwnOp::Sweep, 2),
            (MAPPED, DMA_BADGE, OwnOp::Mapped, 3),
            (SUSPEND, POWER_BADGE, OwnOp::Suspend, 0),
            (RESUME, POWER_BADGE, OwnOp::Resume, 0),
        ]
        {
            let decide =
                |badge, words, caps| OWN_TABLE.admit(label, badge, words, caps).map(|a| a.op);
            assert_eq!(decide(own, words, 0), Ok(op));
            for badge in [
                0,
                ipc::devmgr_labels::driver_badge(blk_labels::MOUNT_AUTHORITY),
                blk_labels::partition_badge(2).unwrap(),
                RegionId(1).badge(),
            ]
            {
                assert_eq!(decide(badge, words, 0), Err(Refusal::WrongKind));
            }
            assert_eq!(decide(own, words + 1, 0), Err(Refusal::WordCount));
            assert_eq!(decide(own, words, 1), Err(Refusal::CapCount));
            assert_eq!(
                blk_labels::TABLE.admit(label, own, words, 0),
                Err(Refusal::UnknownLabel)
            );
            for client in blk_labels::LABELS
            {
                assert_eq!(
                    blk_labels::TABLE.admit(client, own, 2, 0).map(|a| a.op),
                    Err(Refusal::WrongKind)
                );
            }
        }
        assert_ne!(SWEEPER_BADGE, DMA_BADGE);
        assert!(![SWEEPER_BADGE, DMA_BADGE].contains(&POWER_BADGE));
    }

    // Defect caught: a region that waits for devmgr, or that devmgr refused,
    // programmed into the device; a result lost or read as another between the
    // thread that asks devmgr and the service loop; or a state whose signal and
    // answer tell the client two things.
    #[test]
    fn a_mapping_says_the_same_on_the_wire_in_the_signal_and_in_the_answer()
    {
        use ipc::blk_region::{Mapped, Seen, mapped};
        let g = Geometry {
            block_size: 512,
            capacity: 1 << 20,
        };
        let limit = Mapping::Refused(MapRefusal::Limit);
        let fault = Mapping::Refused(MapRefusal::Fault);
        for (mapping, state) in [
            (Mapping::At(0), Mapped::Ready),
            (Mapping::At(0x7000), Mapped::Ready),
            (limit, Mapped::Refused(blk_errors::REGION_LIMIT)),
            (fault, Mapped::Refused(blk_errors::DEVICE_FAULT)),
        ]
        {
            assert_eq!(Mapping::from_wire(mapping.to_wire()), Some(mapping));
            assert_eq!(
                mapped(|_| Seen::Signal(mapping.signal()), || unreachable!()),
                state
            );
            assert_eq!(mapped(|_| Seen::Nothing, || Some(mapping.state())), state);
            let r = Region {
                mapping,
                ..region(1)
            };
            assert_eq!(
                r.span(g, 0, 1).is_some(),
                mapping.state() == blk_errors::SUCCESS
            );
        }
        assert_eq!(Mapping::Pending.signal(), 0);
        assert_eq!(Mapping::from_wire(Mapping::Pending.to_wire()), None);
        assert_eq!(pending(1).span(g, 0, 1), None);
    }

    #[test]
    fn region_access_reads_only_the_two_wire_values()
    {
        assert_eq!(RegionAccess::from_wire(1), Some(RegionAccess::DeviceReads));
        assert_eq!(
            RegionAccess::from_wire(3),
            Some(RegionAccess::DeviceReadsWrites)
        );
        for word in [0, 2, 4, u64::MAX]
        {
            assert_eq!(RegionAccess::from_wire(word), None);
        }
        assert!(!RegionAccess::DeviceReads.device_writes());
        assert!(RegionAccess::DeviceReadsWrites.device_writes());
    }

    #[test]
    fn a_region_transfer_lies_within_the_region_at_a_block_multiple_offset()
    {
        let g = Geometry {
            block_size: 512,
            capacity: 1 << 20,
        };
        let r = region(1);
        assert_eq!(r.span(g, 0, 1), Some((0x10_0000, 512)));
        assert_eq!(r.span(g, 0x200, 2), Some((0x10_0200, 1024)));
        // The last block, and a run that ends exactly at the region's end.
        assert_eq!(r.span(g, 0xFE00, 1), Some((0x10_FE00, 512)));
        assert_eq!(r.span(g, 0, 128), Some((0x10_0000, 0x1_0000)));
        // Past the end, by one block or by an offset at the end.
        assert_eq!(r.span(g, 0xFE00, 2), None);
        assert_eq!(r.span(g, 0x1_0000, 1), None);
        // A misaligned offset, an empty count, and an overflowing offset.
        assert_eq!(r.span(g, 0x100, 1), None);
        assert_eq!(r.span(g, 0, 0), None);
        assert_eq!(r.span(g, u64::MAX - 511, 1), None);
        // A 4096-byte block size measures offsets in its own blocks.
        let g4 = Geometry {
            block_size: 4096,
            capacity: 1 << 20,
        };
        assert_eq!(r.span(g4, 0x200, 1), None);
        assert_eq!(r.span(g4, 0xF000, 1), Some((0x10_F000, 4096)));
    }

    #[test]
    fn a_partition_holds_at_most_its_bound_of_live_regions()
    {
        let mut t: RegionTable<u32> = RegionTable::new();
        let mut first = None;
        for n in 0..MAX_REGIONS_PER_PARTITION
        {
            let id = t.admit(1).expect("under the partition's bound");
            first.get_or_insert(id);
            t.insert(id, region(1), u32::try_from(n).unwrap())
                .expect("admitted");
        }
        assert_eq!(t.admit(1), None);
        // Another partition, and the whole-disk badge, each count alone.
        assert!(t.admit(2).is_some());
        assert!(
            t.admit(ipc::devmgr_labels::driver_badge(
                ipc::blk_labels::MOUNT_AUTHORITY
            ))
            .is_some()
        );
        // Unregistering one frees room for the partition at once.
        assert_eq!(t.remove(first.unwrap()), Some((region(1), 0)));
        assert!(t.admit(1).is_some(), "room after an unregistration");
    }

    // Defect caught: a partition that registers and unregisters in a loop, no
    // ended region settled, filling the sweep queues every partition's
    // registrations take a place in, or the reaper's.
    #[test]
    fn a_partition_that_churns_spends_its_own_room_alone()
    {
        let mut t: RegionTable<()> = RegionTable::new();
        let mut q = SweepQueues::new();
        let mut next_key = 1;
        let mut churned = Vec::new();
        while let Some(id) = t.admit(1)
        {
            assert!(churned.len() < 1000, "the churn is never refused");
            let key = bind(&mut q, &mut next_key).expect("a place for the post");
            t.insert(id, region(1), ()).unwrap();
            assert!(t.remove(id).is_some());
            churned.push((id, key));
        }
        assert_eq!(churned.len(), MAX_UNSETTLED_REGIONS);
        assert_eq!((t.live_of(1), t.ended_of(1)), (0, MAX_UNSETTLED_REGIONS));
        // Every other partition registers up to its own bound.
        for partition in 2..=100
        {
            for _ in 0..MAX_REGIONS_PER_PARTITION
            {
                let id = t.admit(partition).expect("another partition's room");
                assert!(bind(&mut q, &mut next_key).is_some());
                t.insert(id, region(partition), ()).unwrap();
            }
        }
        // Each region settled gives the partition one registration back.
        for (id, key) in churned
        {
            assert_eq!(t.admit(1), None);
            assert_eq!(t.post(id.correlator()), Post::Stale);
            assert!(q.posted(key));
            assert_eq!(t.admit(1), None, "its capabilities are still to go");
            assert_eq!(t.reaped(id), Some(()));
            let again = t.admit(1).expect("the settled region's room");
            t.insert(again, region(1), ()).unwrap();
            assert!(t.remove(again).is_some());
        }
    }

    // Defect caught: a region whose post came first, its client having died,
    // charged for good, or charged no more while its capabilities stand.
    #[test]
    fn an_ended_region_is_charged_until_its_post_and_its_reap_in_either_order()
    {
        let mut t: RegionTable<u8> = RegionTable::new();
        for post_first in [true, false]
        {
            let id = t.admit(1).unwrap();
            t.insert(id, region(1), 7).unwrap();
            assert_eq!(t.reaped(id), None);
            assert!(t.get(id).is_some(), "a live region is not reaped");
            if post_first
            {
                assert_eq!(t.post(id.correlator()), Post::Ended(id, region(1), 7));
                assert_eq!(t.ended_of(1), 1);
                assert_eq!(t.reaped(id), Some(7), "the caller deletes the liveness cap");
            }
            else
            {
                assert!(t.remove(id).is_some());
                assert_eq!(t.reaped(id), None, "the client holds its liveness cap");
                assert_eq!(t.ended_of(1), 1);
                assert_eq!(t.post(id.correlator()), Post::Settled(7));
            }
            assert_eq!(t.ended_of(1), 0);
        }
        assert!(t.ended.is_empty());
    }

    // Defect caught: a region that ends while devmgr is asked to map it left
    // mapped, since neither the service loop nor the asking thread ends it, or
    // ended by both, when the report is made again after its answer was lost and
    // whatever settles the region meanwhile.
    #[test]
    fn exactly_one_side_ends_a_region_whenever_devmgr_answers()
    {
        for refused in [false, true]
        {
            let answer = if refused
            {
                Mapping::Refused(MapRefusal::Limit)
            }
            else
            {
                Mapping::At(0x5000)
            };
            // The report first: the service loop ends the region at its address.
            let mut t: RegionTable<u8> = RegionTable::new();
            let id = t.admit(1).unwrap();
            t.insert(id, pending(1), 3).unwrap();
            assert_eq!(t.report(id, answer), Report::Recorded(3));
            assert_eq!(t.report(id, answer), Report::Known);
            assert_eq!(t.get(id).unwrap().mapping, answer);
            assert_eq!(t.remove(id).unwrap().0.mapping, answer);
            assert_eq!(t.report(id, answer), Report::Known);
            assert_eq!(t.post(id.correlator()), Post::Stale);
            assert_eq!(t.report(id, answer), Report::Known);

            // The end first, by the client or by its death: the report ends it.
            for died in [false, true]
            {
                let id = t.admit(1).unwrap();
                t.insert(id, pending(1), 4).unwrap();
                if died
                {
                    assert_eq!(t.post(id.correlator()), Post::Ended(id, pending(1), 4));
                }
                else
                {
                    assert_eq!(t.remove(id), Some((pending(1), 4)));
                    assert_eq!(t.post(id.correlator()), Post::Stale);
                }
                assert_eq!(t.report(id, answer), Report::Ended);
                assert_eq!(t.report(id, answer), Report::Ended);
                assert_eq!(t.reaped(id), Some(4));
            }
        }
        // A report that names nothing changes nothing.
        let mut t: RegionTable<u8> = RegionTable::new();
        assert_eq!(t.report(RegionId(9), Mapping::At(0)), Report::Known);
    }

    // Defect caught: a client that replaces every region it holds refused for
    // the ones it gave up, whose posts are still to come.
    #[test]
    fn a_partition_replaces_all_its_regions_before_any_post()
    {
        let mut t: RegionTable<()> = RegionTable::new();
        for _ in 0..2
        {
            while t.remove_one_of(1).is_some()
            {}
            for _ in 0..MAX_REGIONS_PER_PARTITION
            {
                let id = t.admit(1).expect("a replacement");
                t.insert(id, region(1), ()).unwrap();
            }
        }
        assert_eq!(t.live_of(1), MAX_REGIONS_PER_PARTITION);
        assert_eq!(t.ended_of(1), MAX_REGIONS_PER_PARTITION);
    }

    // Defect caught: a fixed table of region slots bounding the mounts of one
    // disk (32 slots held 14 fatfs mounts beside swapd).
    #[test]
    fn no_count_but_each_partitions_bound_limits_the_table()
    {
        let mut t: RegionTable<()> = RegionTable::new();
        for partition in 1..=300
        {
            for _ in 0..MAX_REGIONS_PER_PARTITION
            {
                let id = t.admit(partition).expect("each partition's bound alone");
                t.insert(id, region(partition), ()).expect("admitted");
            }
            assert_eq!(t.admit(partition), None);
        }
        assert_eq!(t.live(), 300 * MAX_REGIONS_PER_PARTITION);
        // Every region leaves the table, its entry with it.
        for partition in 1..=300
        {
            while t.remove_one_of(partition).is_some()
            {}
        }
        assert_eq!(t.live(), 0);
        assert!(t.entries.is_empty());
    }

    // Defect caught: a stale post or request naming a later registration,
    // as an identifier taken again would.
    #[test]
    fn an_identifier_is_never_taken_twice_and_a_removed_one_names_nothing()
    {
        let mut t: RegionTable<u8> = RegionTable::new();
        let old = t.admit(1).unwrap();
        t.insert(old, region(1), 1).unwrap();
        assert!(t.get(old).is_some());
        assert!(t.remove(old).is_some());
        assert_eq!(t.get(old), None, "unregistered");
        assert_eq!(t.remove(old), None, "a second unregistration finds nothing");
        // A registration that failed after its admission takes its
        // identifier all the same: a binding made for it may still post.
        let failed = t.admit(1).unwrap();
        let new = t.admit(1).unwrap();
        assert!(new != old && new != failed && failed != old);
        t.insert(new, region(1), 2).unwrap();
        for stale in [old, failed]
        {
            assert_eq!(t.get(stale), None);
            assert_eq!(t.post(stale.correlator()), Post::Stale);
        }
        assert_eq!(t.get(new), Some(&region(1)));
    }

    #[test]
    fn a_post_for_a_live_region_ends_it()
    {
        let mut t: RegionTable<u8> = RegionTable::new();
        let id = t.admit(9).unwrap();
        t.insert(id, region(9), 4).unwrap();
        assert_eq!(t.post(id.correlator()), Post::Ended(id, region(9), 4));
        assert_eq!(t.get(id), None);
        assert_eq!(t.live(), 0);
        assert_eq!(t.post(id.correlator()), Post::Stale);
    }

    #[test]
    fn a_post_that_names_no_live_region_changes_nothing()
    {
        let mut t: RegionTable<u8> = RegionTable::new();
        let id = t.admit(1).unwrap();
        // Admitted but not yet inserted: no region of it is live.
        assert_eq!(t.post(id.correlator()), Post::Stale);
        t.insert(id, region(1), 0).unwrap();
        for c in [0, id.correlator() + 1, IDENTITY_MASK + 1, u64::MAX]
        {
            assert_eq!(t.post(c), Post::Stale);
        }
        assert!(t.get(id).is_some());
    }

    #[test]
    fn insert_refuses_an_identifier_not_taken_or_already_live()
    {
        let mut t: RegionTable<u8> = RegionTable::new();
        let id = t.admit(1).unwrap();
        t.insert(id, region(1), 1).unwrap();
        assert_eq!(t.insert(id, region(1), 2), Err(2));
        assert_eq!(t.insert(RegionId(id.0 + 1), region(1), 3), Err(3));
        assert_eq!(t.insert(RegionId(0), region(1), 4), Err(4));
        assert_eq!(t.live(), 1);
    }

    #[test]
    fn identifiers_stop_at_the_identity_field()
    {
        let mut t: RegionTable<()> = RegionTable::new();
        t.next_id = IDENTITY_MASK;
        let last = t.admit(1).expect("the last identifier");
        assert_eq!(last, RegionId(IDENTITY_MASK));
        assert_eq!(t.admit(1), None);
        assert_eq!(t.admit(2), None);
        t.insert(last, region(1), ()).unwrap();
        assert!(t.get(last).is_some());
    }

    #[test]
    fn kept_names_only_the_live_registration()
    {
        let mut t: RegionTable<u8> = RegionTable::new();
        let id = t.admit(3).unwrap();
        assert_eq!(t.kept(id), None);
        t.insert(id, region(3), 7).unwrap();
        assert_eq!(t.kept(id), Some(&7));
        assert_eq!(t.kept(RegionId(id.0 + 1)), None);
        t.remove(id).unwrap();
        assert_eq!(t.kept(id), None);
    }

    /// Place one binding in `q`, making a queue keyed `*next_key` when
    /// [`SweepQueues::place`] asks for one; the key bound, or `None` at
    /// [`Placement::Full`].
    fn bind(q: &mut SweepQueues, next_key: &mut u64) -> Option<u64>
    {
        let key = match q.place()
        {
            Placement::Queue(key) => key,
            Placement::Grow(capacity) =>
            {
                let key = *next_key;
                *next_key += 1;
                assert!(q.add(key, capacity));
                key
            }
            Placement::Full => return None,
        };
        assert!(q.bound(key));
        Some(key)
    }

    #[test]
    fn the_first_binding_makes_a_queue_and_each_full_one_the_next_at_twice_its_size()
    {
        let mut q = SweepQueues::new();
        assert_eq!(q.place(), Placement::Grow(FIRST_SWEEP_QUEUE));
        let mut key = 1;
        for _ in 0..FIRST_SWEEP_QUEUE
        {
            assert_eq!(bind(&mut q, &mut key), Some(1));
        }
        assert_eq!(q.place(), Placement::Grow(2 * FIRST_SWEEP_QUEUE));
        assert_eq!(bind(&mut q, &mut key), Some(2));
        // A post on the first queue gives it room again, and it is placed
        // first.
        assert!(q.posted(1));
        assert_eq!(q.place(), Placement::Queue(1));
        assert_eq!(q.awaiting(), u64::from(FIRST_SWEEP_QUEUE));
    }

    #[test]
    fn queues_grow_to_the_kernels_capacity_and_stop_at_their_bound()
    {
        let mut q = SweepQueues::new();
        let mut capacity = FIRST_SWEEP_QUEUE;
        for key in 1..=u64::from(MAX_SWEEP_QUEUES)
        {
            assert_eq!(q.place(), Placement::Grow(capacity));
            assert!(q.add(key, capacity));
            for _ in 0..capacity
            {
                assert!(q.bound(key));
            }
            assert!(!q.bound(key), "a full queue takes no binding");
            capacity = (capacity * 2).min(syscall_abi::EVENT_QUEUE_MAX_CAPACITY);
        }
        assert_eq!(q.place(), Placement::Full);
        assert!(!q.add(99, 64), "no queue past the bound");
        assert_eq!(
            q.awaiting(),
            u64::from(FIRST_SWEEP_QUEUE) * ((1 << MAX_SWEEP_QUEUES) - 1)
        );
        // The kernel's cap holds the doubling, past the bound too.
        let mut big = SweepQueues::new();
        assert!(big.add(1, syscall_abi::EVENT_QUEUE_MAX_CAPACITY));
        for _ in 0..syscall_abi::EVENT_QUEUE_MAX_CAPACITY
        {
            assert!(big.bound(1));
        }
        assert_eq!(
            big.place(),
            Placement::Grow(syscall_abi::EVENT_QUEUE_MAX_CAPACITY)
        );
    }

    #[test]
    fn a_queue_is_recorded_once_and_a_post_naming_none_awaiting_changes_nothing()
    {
        let mut q = SweepQueues::new();
        assert!(!q.posted(1), "no queue");
        assert!(q.add(1, 4));
        assert!(!q.add(1, 4), "already recorded");
        assert!(!q.add(2, 0), "an empty queue");
        assert!(!q.posted(1), "nothing awaits");
        assert!(!q.bound(2), "no such queue");
        assert!(q.bound(1));
        assert!(q.posted(1));
        assert!(!q.posted(1));
        assert_eq!(q.awaiting(), 0);
        // A queue a binding awaits on stays recorded; an idle one is dropped.
        assert!(q.bound(1));
        assert!(!q.forget(1));
        assert!(q.posted(1));
        assert!(q.forget(1));
        assert!(!q.forget(1));
        assert_eq!(q.place(), Placement::Grow(FIRST_SWEEP_QUEUE));
    }

    // Defect caught: a bind that finds its queue without a free observer
    // node, or a post that finds it without an entry, which would leave a
    // dead client's region registered.
    #[test]
    fn no_queue_ever_awaits_past_its_capacity_in_any_interleaving()
    {
        // A seeded walk over binds and posts, the posts in any order.
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut q = SweepQueues::new();
        let mut key = 1;
        let mut awaiting: Vec<u64> = Vec::new();
        for _ in 0..20_000
        {
            // Bind more often than post, so the queues grow.
            if next() % 5 < 3
            {
                if let Some(k) = bind(&mut q, &mut key)
                {
                    awaiting.push(k);
                }
            }
            else if !awaiting.is_empty()
            {
                let at = usize::try_from(next() % awaiting.len() as u64).unwrap();
                assert!(q.posted(awaiting.swap_remove(at)));
            }
            assert!(q.queues.iter().all(|s| s.awaiting <= s.capacity));
            assert_eq!(q.awaiting(), awaiting.len() as u64);
        }
        assert!(q.queues.len() > 1, "the walk grew the queues");
        for k in awaiting
        {
            assert!(q.posted(k));
        }
        assert_eq!(q.awaiting(), 0);
    }

    /// Register a region through `badge` in `g`, keeping `kept` with it.
    fn grant_region(g: &mut Grants<u8, char>, badge: u64, kept: u8) -> RegionId
    {
        let id = g.admit_region(badge).expect("region admitted");
        g.insert_region(id, region(badge), kept)
            .expect("admitted identifier free");
        id
    }

    /// Retire `badge` in `g`, a partition badge being its grant's identity
    /// (a client badge with no right), returning what was kept with each region it
    /// ended, sorted, or `None` when the retire was refused.
    fn retire(g: &mut Grants<u8, char>, badge: u64) -> Option<Vec<u8>>
    {
        let mut ended = Vec::new();
        let done = g.retire(badge, |_, r, kept| {
            assert_eq!(r.partition, badge, "a retire ended another badge's region");
            ended.push(kept);
        });
        ended.sort_unstable();
        done.map(|_| ended)
    }

    // Defect caught: a partition grant revoked by its granter leaving the
    // revoked holder's regions live, or ending another grant's.
    #[test]
    fn a_retire_ends_every_region_of_its_badge_and_no_other()
    {
        let mut g: Grants<u8, char> = Grants::new();
        let a = g.register_partition(0, 64, 'e').unwrap();
        let b = g.register_partition(64, 64, 'e').unwrap();
        let disk = ipc::devmgr_labels::driver_badge(ipc::blk_labels::MOUNT_AUTHORITY);
        let ids: Vec<RegionId> = [(1, a), (2, b), (3, a), (4, disk), (5, a)]
            .into_iter()
            .map(|(kept, badge)| grant_region(&mut g, badge, kept))
            .collect();
        assert_eq!(retire(&mut g, a), Some(vec![1, 3, 5]));
        assert_eq!(g.regions_of(a), 0);
        assert_eq!(g.region(ids[1]).map(|(_, k)| *k), Some(2));
        assert_eq!(g.region(ids[3]).map(|(_, k)| *k), Some(4));
        for &i in &[ids[0], ids[2], ids[4]]
        {
            assert!(g.region(i).is_none());
            // The post its release owes names no region.
            assert_eq!(g.post(i.correlator()), Post::Stale);
        }
        // A whole-disk badge, a retired one, and a region's are not retired.
        assert_eq!(retire(&mut g, disk), None);
        assert_eq!(retire(&mut g, a), None);
        assert_eq!(retire(&mut g, ids[1].badge()), None);
        assert_eq!(g.regions_of(disk), 1);
    }

    /// One request of a cut-off holder of a partition grant, sent before
    /// the granter's retire and served at any point around it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Late
    {
        /// `BLK_REGISTER_REGION` on the partition cap.
        Register,
        /// `BLK_GET_GEOMETRY` or another request scoped by the badge.
        Transfer,
        /// `BLK_READ_REGION` on a region registered before any of these.
        RegionTransfer,
        /// A second `BLK_RETIRE_PARTITION` on the badge.
        Retire,
    }

    /// Every ordering of `items`.
    fn orderings<T: Copy>(items: &[T]) -> Vec<Vec<T>>
    {
        if items.len() <= 1
        {
            return vec![items.to_vec()];
        }
        let mut out = Vec::new();
        for i in 0..items.len()
        {
            let mut rest = items.to_vec();
            let first = rest.remove(i);
            for mut tail in orderings(&rest)
            {
                tail.insert(0, first);
                out.push(tail);
            }
        }
        out
    }

    // Defect caught: a request the cut-off holder sent before the retire and
    // the driver served after it (a registration that resolved its cap
    // before the revoke and queued after the retire), leaving the holder a
    // region, a transfer, or an effect on the next grant of the range.
    #[test]
    fn no_request_carrying_a_retired_badge_is_served_in_any_order()
    {
        // `None` marks the granter's retire; the rest are the holder's.
        let mut events: Vec<Option<Late>> = vec![None];
        events.extend(
            [
                Late::Register,
                Late::Transfer,
                Late::RegionTransfer,
                Late::Retire,
            ]
            .map(Some),
        );
        for order in orderings(&events)
        {
            let mut g: Grants<u8, char> = Grants::new();
            let other = g.register_partition(0, 64, 'e').unwrap();
            let kept_other = grant_region(&mut g, other, 9);
            let badge = g.register_partition(0, 64, 'e').unwrap();
            let early = grant_region(&mut g, badge, 1);
            let mut retired = false;
            for event in &order
            {
                match event
                {
                    None =>
                    {
                        let ended = retire(&mut g, badge);
                        // A late retire that came first took the regions.
                        assert_eq!(ended.is_some(), !retired, "{order:?}");
                        retired = true;
                    }
                    Some(Late::Register) =>
                    {
                        let admitted = g.admit_region(badge);
                        assert_eq!(admitted.is_ok(), !retired, "{order:?}");
                        if let Ok(id) = admitted
                        {
                            g.insert_region(id, region(badge), 2).unwrap();
                        }
                    }
                    Some(Late::Transfer) =>
                    {
                        assert_eq!(g.scope(badge).is_some(), !retired, "{order:?}");
                    }
                    Some(Late::RegionTransfer) =>
                    {
                        assert_eq!(g.region(early).is_some(), !retired, "{order:?}");
                    }
                    Some(Late::Retire) =>
                    {
                        let ended = retire(&mut g, badge);
                        assert_eq!(ended.is_some(), !retired, "{order:?}");
                        retired = true;
                    }
                }
            }
            assert!(retired);
            assert_eq!(g.regions_of(badge), 0, "{order:?}");
            assert_eq!(g.scope(badge), None, "{order:?}");
            assert_eq!(
                g.admit_region(badge),
                Err(RegionRefusal::NoScope),
                "{order:?}"
            );
            // The other grant of the same range is untouched.
            assert_eq!(g.region(kept_other).map(|(_, k)| *k), Some(9));
            // The granter grants the range again under a new badge.
            let again = g.register_partition(0, 64, 'e').unwrap();
            assert!(again != badge && again != other, "{order:?}");
            grant_region(&mut g, again, 3);
            assert_eq!(g.scope(badge), None, "{order:?}");
        }
    }

    // Defect caught: a REGISTER_PARTITION reply that never reached its caller
    // (it died, or its CSpace could not take the cap) leaving its grant in the
    // table for the driver's life, one more entry for each retry.
    #[test]
    fn a_grant_whose_reply_is_lost_is_retired_and_a_delivered_one_kept()
    {
        let mut g: Grants<u8, char> = Grants::new();
        // Nothing waits: a settle changes nothing, delivered or not.
        assert_eq!(g.settle_delivery(Delivery::Lost), None);

        let lost: Vec<u64> = (0..4)
            .map(|_| {
                let badge = g.register_partition(0, 64, 'e').unwrap();
                g.await_delivery(badge);
                assert_eq!(g.settle_delivery(Delivery::Lost), Some((badge, 'e')));
                badge
            })
            .collect();
        let kept = g.register_partition(0, 64, 'e').unwrap();
        g.await_delivery(kept);
        assert_eq!(g.settle_delivery(Delivery::Delivered), None);
        // A later turn's settle, with nothing waiting, keeps the grant.
        assert_eq!(g.settle_delivery(Delivery::Lost), None);

        for &badge in &lost
        {
            assert_eq!(g.scope(badge), None);
            assert_eq!(g.admit_region(badge), Err(RegionRefusal::NoScope));
            assert_eq!(
                retire(&mut g, badge),
                None,
                "a lost grant is already retired"
            );
        }
        assert!(matches!(g.scope(kept), Some(Scope::Partition(_))));
        // Only the delivered grant is left: its retire empties the table.
        assert_eq!(retire(&mut g, kept), Some(vec![]));
        assert_eq!(g.partitions.entries, []);
    }

    // Defect caught: a grant past the members the service loop's wait set can
    // hold, a refused registration's endpoint lost, or a retired grant's
    // endpoint counted no more while the reaper still has it, or for good; or a
    // retired grant counted no more while its holder keeps a liveness cap, so that
    // holders of retired grants fill the sweep queues.
    #[test]
    fn a_grant_counts_against_the_bound_until_nothing_of_it_is_left()
    {
        let mut g: Grants<u8, char> = Grants::new();
        let ids: Vec<u64> = (0..MAX_GRANTS)
            .map(|_| g.register_partition(0, 1, 'e').unwrap())
            .collect();
        assert_eq!(g.register_partition(0, 1, 'x'), Err('x'));
        let region = grant_region(&mut g, ids[2], 5);
        assert_eq!(g.retire(ids[0], |_, _, _| {}), Some('e'));
        assert_eq!(g.endpoint(ids[0]), None);
        assert_eq!(g.endpoint(ids[1]), Some(&'e'));
        assert_eq!(g.register_partition(0, 1, 'x'), Err('x'));
        g.grant_reaped(ids[0]);
        g.register_partition(0, 1, 'x').unwrap();
        assert_eq!(g.register_partition(0, 1, 'x'), Err('x'));
        assert_eq!(g.held(), MAX_GRANTS + 1);

        // A grant retired with a region: each of the three ends is waited for.
        assert_eq!(g.retire(ids[2], |_, _, _| {}), Some('e'));
        assert_eq!(g.reaped(region), None);
        g.grant_reaped(ids[2]);
        assert_eq!(g.register_partition(0, 1, 'x'), Err('x'));
        assert_eq!(g.post(region.correlator()), Post::Settled(5));
        g.register_partition(0, 1, 'x').unwrap();
        assert_eq!(g.held(), MAX_GRANTS);
    }

    #[test]
    fn a_retired_badge_never_scopes_even_one_minted_past_it()
    {
        let mut g: Grants<u8, char> = Grants::new();
        let a = g.register_partition(0, 8, 'e').unwrap();
        assert!(retire(&mut g, a).is_some());
        for _ in 0..16
        {
            let b = g.register_partition(0, 8, 'e').unwrap();
            assert_ne!(b, a);
            assert_eq!(g.scope(a), None);
        }
        assert_eq!(g.scope(0), None);
        assert_eq!(
            g.scope(ipc::devmgr_labels::driver_badge(
                ipc::blk_labels::MOUNT_AUTHORITY
            )),
            Some(Scope::WholeDisk)
        );
    }
}
