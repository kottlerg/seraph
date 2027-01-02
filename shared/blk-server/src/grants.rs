// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/blk-server/src/grants.rs

//! The partition grants of a block server and what a request's badge reaches
//! ([`Grants`]).

use alloc::vec::Vec;

use ipc::blk_labels;

use crate::regions::{MAX_UNSETTLED_REGIONS, Mapping, Post, Region, RegionId, RegionTable, Report};
use crate::sweep::{FIRST_SWEEP_QUEUE, MAX_SWEEP_QUEUES};
use crate::transfer::PartitionRequest;

/// Partition grants the server holds something for at once: the live ones,
/// each of whose endpoints is a member of the service loop's wait set beside
/// the service endpoint, and the retired ones the server has not settled, whose
/// endpoint the reaper has not deleted yet or one of whose regions still counts
/// ([`MAX_UNSETTLED_REGIONS`]). One less than the members a wait set can have, the
/// service endpoint being one. A registration past it is refused
/// (`blk_errors::REGISTER_REJECTED`); `docs/limits.md` classifies the bound.
pub const MAX_GRANTS: usize = syscall_abi::WAIT_SET_MAX_MEMBERS as usize - 1;

/// What a partition grant lets its holder do, for the grant's life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartitionAccess
{
    /// `blk_labels::PARTITION_READ_ONLY`: read. Every write and every flush is
    /// refused.
    ReadOnly,
    /// `blk_labels::PARTITION_READ_WRITE`: read, write and flush.
    ReadWrite,
}

impl PartitionAccess
{
    /// The access `REGISTER_PARTITION`'s `data[2]` names; `None` for every value
    /// but the two.
    #[must_use]
    pub fn from_wire(word: u64) -> Option<Self>
    {
        match word
        {
            blk_labels::PARTITION_READ_ONLY => Some(Self::ReadOnly),
            blk_labels::PARTITION_READ_WRITE => Some(Self::ReadWrite),
            _ => None,
        }
    }
}

/// Per-badge partition bound: the LBA range, in logical blocks, a
/// partition-badged caller may access, the disk it is on, and how.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionBound
{
    pub badge: u64,
    pub base_lba: u64,
    pub length_lba: u64,
    /// The number of the disk, 0 for a server of one.
    pub disk: u64,
    pub access: PartitionAccess,
}

/// The partition grants registered on the server, keyed by partition badge.
///
/// Each registration is one grant and takes a fresh badge, one no earlier
/// registration had, whether or not its range is already registered; a
/// retire ([`Grants::retire`], or [`Grants::settle_delivery`] for a grant
/// whose reply never reached its caller) removes the entry, and its badge
/// names nothing from then on. The table holds one entry per live grant, with
/// what the server keeps for the grant, its endpoint, and grows on the heap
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

/// A retired grant the server still holds something for.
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

    /// Register the range `request` names as a new grant, keeping `endpoint` with
    /// it, and return the grant's fresh identity.
    ///
    /// # Errors
    /// `endpoint`, for an empty range, past [`MAX_GRANTS`], when the
    /// fresh-identity counter has passed the identity field, or when the heap
    /// cannot grow the table or the record of its retired grants.
    pub fn register(&mut self, request: PartitionRequest, endpoint: E) -> Result<u64, E>
    {
        let identity = self.next_identity;
        let held = self.held();
        let Some(badge) = blk_labels::partition_badge(identity)
        else
        {
            return Err(endpoint);
        };
        if request.length_lba == 0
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
            base_lba: request.base_lba,
            length_lba: request.length_lba,
            disk: request.disk,
            access: request.access,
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

/// What a request's badge reaches, as [`Grants::scope`] resolves it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope
{
    /// A whole-disk cap: the whole of the disk of this number.
    WholeDisk(u64),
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
    /// ended ones still charged, or the server cannot pay for the region's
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

/// The server's grants: the partition badges it minted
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
/// `K` is what the server keeps for each region and `E` for each grant, its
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

    /// `REGISTER_PARTITION`: grant the range `request` names under
    /// a fresh identity, which it returns, keeping `endpoint` with the grant
    /// ([`PartitionTable::register`]).
    ///
    /// # Errors
    /// `endpoint`, when the grant cannot be made.
    pub fn register_partition(&mut self, request: PartitionRequest, endpoint: E) -> Result<u64, E>
    {
        self.partitions.register(request, endpoint)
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
        if let Some(disk) = blk_labels::disk_number(badge)
        {
            return Some(Scope::WholeDisk(disk));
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

    /// The grants and regions the server holds something for, each of which puts
    /// one job in the [`crate::JobQueue`] at a time at most.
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

    /// Record the mapper's answer for a region ([`RegionTable::report`]).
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

#[cfg(test)]
mod tests
{
    use std::vec;

    use ipc::badge::{Badge, Rights};

    use super::*;
    use crate::regions::tests::{OWN_BADGE, region};

    /// A read-write request for `length` blocks from `base` of the first disk.
    fn range(base: u64, length: u64) -> PartitionRequest
    {
        PartitionRequest {
            disk: 0,
            base_lba: base,
            length_lba: length,
            access: PartitionAccess::ReadWrite,
        }
    }

    // Defect caught: a second grant of a range sharing the first's badge, so
    // retiring one grant would cut off the other, or a retired badge minted
    // again for a later grant, reaching its holder's late requests.
    #[test]
    fn every_registration_is_a_fresh_badge_and_a_removed_one_names_nothing()
    {
        let mut t = PartitionTable::new();
        let a = t.register(range(2048, 100), 'a').expect("fresh range");
        let b = t
            .register(range(2048, 100), 'b')
            .expect("the same range again");
        assert_ne!(a, b);
        assert_eq!(t.entries.len(), 2);
        assert_eq!(
            t.lookup(a),
            Some(PartitionBound {
                badge: a,
                base_lba: 2048,
                length_lba: 100,
                disk: 0,
                access: PartitionAccess::ReadWrite
            })
        );
        assert_eq!(t.remove(a), Some('a'));
        assert_eq!(t.remove(a), None);
        assert_eq!(t.lookup(a), None);
        assert!(t.lookup(b).is_some());
        let c = t
            .register(range(2048, 100), 'c')
            .expect("the range after its retire");
        assert!(c != a && c != b);
        assert_eq!(t.entries.len(), 2);
    }

    #[test]
    fn partition_table_refuses_empty_ranges_and_never_names_badge_zero()
    {
        let mut t = PartitionTable::new();
        assert_eq!(t.register(range(10, 0), 'e'), Err('e'));
        assert_eq!(t.lookup(0), None);
        let a = t.register(range(10, 1), 'e').expect("fresh range");
        assert_ne!(a, 0);
        assert_eq!(t.lookup(a + 1), None);
    }

    // Defect caught: a partition badge minted past the identity field (into
    // the rights or kind), or over devmgr's reserved identity.
    #[test]
    fn partition_badges_stop_at_the_identity_field()
    {
        let mut t = PartitionTable::new();
        let first = t.register(range(0, 1), 'e').expect("first fresh badge");
        assert_eq!(
            ipc::badge::Badge::from_raw(first).identity(),
            ipc::devmgr_labels::DRIVER_CLIENT_IDENTITY + 1
        );
        t.next_identity = ipc::badge::IDENTITY_MASK;
        let last = t.register(range(0, 1), 'e').expect("last fresh badge");
        assert_eq!(last, ipc::badge::IDENTITY_MASK);
        assert_eq!(t.register(range(1, 1), 'e'), Err('e'));
        assert_eq!(t.register(range(0, 1), 'e'), Err('e'));
        assert!(t.lookup(last).is_some());
    }

    // Defect caught: a grant's range, or the whole disk, reached on a badge
    // that carries neither: a wider client badge without the mount right, or
    // one of another kind over a live grant's identity.
    #[test]
    fn a_badge_scopes_by_the_mount_right_or_its_grant()
    {
        use ipc::badge::Kind;
        let mut g: Grants<(), ()> = Grants::new();
        let grant = g.register_partition(range(8, 4), ()).expect("grant");
        let whole = ipc::devmgr_labels::driver_badge(blk_labels::MOUNT_AUTHORITY);
        assert_eq!(g.scope(whole), Some(Scope::WholeDisk(0)));
        assert!(matches!(g.scope(grant), Some(Scope::Partition(_))));
        let identity = Badge::from_raw(grant).identity();
        for badge in [
            0,
            OWN_BADGE,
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
        let a = g.register_partition(range(0, 64), 'e').unwrap();
        let b = g.register_partition(range(64, 64), 'e').unwrap();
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
    // the server served after it (a registration that resolved its cap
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
            let other = g.register_partition(range(0, 64), 'e').unwrap();
            let kept_other = grant_region(&mut g, other, 9);
            let badge = g.register_partition(range(0, 64), 'e').unwrap();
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
            let again = g.register_partition(range(0, 64), 'e').unwrap();
            assert!(again != badge && again != other, "{order:?}");
            grant_region(&mut g, again, 3);
            assert_eq!(g.scope(badge), None, "{order:?}");
        }
    }

    // Defect caught: a REGISTER_PARTITION reply that never reached its caller
    // (it died, or its CSpace could not take the cap) leaving its grant in the
    // table for the server's life, one more entry for each retry.
    #[test]
    fn a_grant_whose_reply_is_lost_is_retired_and_a_delivered_one_kept()
    {
        let mut g: Grants<u8, char> = Grants::new();
        // Nothing waits: a settle changes nothing, delivered or not.
        assert_eq!(g.settle_delivery(Delivery::Lost), None);

        let lost: Vec<u64> = (0..4)
            .map(|_| {
                let badge = g.register_partition(range(0, 64), 'e').unwrap();
                g.await_delivery(badge);
                assert_eq!(g.settle_delivery(Delivery::Lost), Some((badge, 'e')));
                badge
            })
            .collect();
        let kept = g.register_partition(range(0, 64), 'e').unwrap();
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
            .map(|_| g.register_partition(range(0, 1), 'e').unwrap())
            .collect();
        assert_eq!(g.register_partition(range(0, 1), 'x'), Err('x'));
        let region = grant_region(&mut g, ids[2], 5);
        assert_eq!(g.retire(ids[0], |_, _, _| {}), Some('e'));
        assert_eq!(g.endpoint(ids[0]), None);
        assert_eq!(g.endpoint(ids[1]), Some(&'e'));
        assert_eq!(g.register_partition(range(0, 1), 'x'), Err('x'));
        g.grant_reaped(ids[0]);
        g.register_partition(range(0, 1), 'x').unwrap();
        assert_eq!(g.register_partition(range(0, 1), 'x'), Err('x'));
        assert_eq!(g.held(), MAX_GRANTS + 1);

        // A grant retired with a region: each of the three ends is waited for.
        assert_eq!(g.retire(ids[2], |_, _, _| {}), Some('e'));
        assert_eq!(g.reaped(region), None);
        g.grant_reaped(ids[2]);
        assert_eq!(g.register_partition(range(0, 1), 'x'), Err('x'));
        assert_eq!(g.post(region.correlator()), Post::Settled(5));
        g.register_partition(range(0, 1), 'x').unwrap();
        assert_eq!(g.held(), MAX_GRANTS);
    }

    #[test]
    fn a_retired_badge_never_scopes_even_one_minted_past_it()
    {
        let mut g: Grants<u8, char> = Grants::new();
        let a = g.register_partition(range(0, 8), 'e').unwrap();
        assert!(retire(&mut g, a).is_some());
        for _ in 0..16
        {
            let b = g.register_partition(range(0, 8), 'e').unwrap();
            assert_ne!(b, a);
            assert_eq!(g.scope(a), None);
        }
        assert_eq!(g.scope(0), None);
        assert_eq!(
            g.scope(ipc::devmgr_labels::driver_badge(
                ipc::blk_labels::MOUNT_AUTHORITY
            )),
            Some(Scope::WholeDisk(0))
        );
    }
}
