// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/blk-server/src/regions.rs

//! The regions a block server's clients registered: their identifiers, badges
//! and correlators, how each stands, and what a transfer on one spans
//! ([`RegionTable`]).

use alloc::vec::Vec;

use ipc::badge::{Badge, IDENTITY_MASK, Rights};
use ipc::{blk_errors, blk_labels};

use crate::Geometry;

/// Regions one partition holds at once (`BLK_REGISTER_REGION`); the
/// whole-disk badge counts as one partition. swapd's three staging buffers
/// are the most one client registers; `docs/limits.md` classifies the bound.
///
/// No other count bounds the server's regions: [`RegionTable`] and
/// [`crate::SweepQueues`] grow as regions are registered, so the regions of one
/// disk are bounded by its live partition grants, which only a
/// `blk_labels::MOUNT_AUTHORITY` holder registers, and this bound.
pub const MAX_REGIONS_PER_PARTITION: usize = 4;

/// Registrations of one partition the server holds something for at once: its
/// live regions, and its ended ones not settled yet. An ended region holds a
/// place in a sweep queue ([`crate::SweepQueues`]) and its liveness Notification until
/// the service loop has applied its sole-reference post, which comes once the
/// client has deleted its liveness cap, and one in the queue of the thread that
/// unmaps it ([`crate::JobQueue`]) and then the reaper's (`cap_reaper::Reaper`) until its
/// other capabilities are gone. Twice [`MAX_REGIONS_PER_PARTITION`], so a client
/// that replaces every region it holds is never refused for the ones it gave
/// up, while one that registers and unregisters in a loop spends its own room
/// and no other partition's; `docs/limits.md` classifies the bound.
pub const MAX_UNSETTLED_REGIONS: usize = 2 * MAX_REGIONS_PER_PARTITION;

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
    /// The mapper is at one of its bounds (`blk_errors::REGION_LIMIT`).
    Limit,
    /// Another refusal, or a failed call (`blk_errors::DEVICE_FAULT`).
    Fault,
}

/// How a registered region stands with the mapper, which the server asks on a thread
/// of its own ([`crate::JobQueue`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapping
{
    /// The mapper has not answered yet.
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

    /// The bit the server signals on the region's liveness Notification once the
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

    /// The two words in which the mapping thread reports the result to the service loop: [`Mapping::state`], and the device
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

    /// The result such a report's words carry; `None` for words that carry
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
    /// The bit the server signals for it on the region's liveness Notification.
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
/// with the mapper, its length, and the device's access.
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
    /// the run passes the region's end; the server answers each with
    /// `blk_errors::INVALID_MEMORY_CAP`. Returns `None` for a region that is
    /// not mapped too, which the server answers with [`Mapping::state`] before it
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

/// One registered region, with what the server keeps for it (`K`: its
/// capabilities).
struct Entry<K>
{
    id: RegionId,
    region: Region,
    kept: K,
}

/// An ended region the server still holds something for, charged to the badge
/// it was registered through until its post is applied and its capabilities
/// are gone.
struct Ended<K>
{
    id: RegionId,
    partition: u64,
    kept: K,
    /// It ended while the mapper was asked to map it, so the thread that asked ends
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

/// What a report of the mapper's answer did to the region table
/// ([`RegionTable::report`]).
#[derive(Debug, PartialEq, Eq)]
pub enum Report<K>
{
    /// The region stands as reported; the caller signals its client.
    Recorded(K),
    /// The region ended while the mapper was asked, so the thread that asked unmaps
    /// it and ends its capabilities.
    Ended,
    /// The region's result was known already, the report being made again after
    /// its answer was lost.
    Known,
}

/// The server's registered regions, one heap entry for each live region.
///
/// A registration is admitted ([`RegionTable::admit`]), which takes its
/// identifier and the room for its entry, and inserted once the server has
/// made its capabilities ([`RegionTable::insert`]), its mapping
/// [`Mapping::Pending`] until the mapper's answer is reported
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
    /// server maps the region. `None`, taking nothing, when `partition`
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

    /// Regions the server holds something for, over every partition.
    pub(crate) fn held(&self) -> usize
    {
        self.entries.len().saturating_add(self.ended.len())
    }

    /// Record `mapping`, the mapper's answer for the region `id` names, which was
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
    /// but for its liveness cap: the server holds nothing more for it once its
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

#[cfg(test)]
pub(crate) mod tests
{
    use super::*;
    use crate::sweep::SweepQueues;
    use crate::sweep::tests::bind;

    /// A badge of the server's own kind, as its threads' requests to the service
    /// loop carry.
    pub(crate) const OWN_BADGE: u64 =
        Badge::with_identity_bits(blk_labels::DRIVER, Rights::NONE, 1).raw();

    pub(crate) fn region(partition: u64) -> Region
    {
        Region {
            partition,
            mapping: Mapping::At(0x10_0000),
            len: 0x1_0000,
            access: RegionAccess::DeviceReadsWrites,
        }
    }

    /// A region the mapper has not answered for.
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
            OWN_BADGE,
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

    // Defect caught: a region that waits for the mapper, or that the mapper refused,
    // programmed into the device; a result lost or read as another between the
    // thread that asks the mapper and the service loop; or a state whose signal and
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

    // Defect caught: a region that ends while the mapper is asked to map it left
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
}
