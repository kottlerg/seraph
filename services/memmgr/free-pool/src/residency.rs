// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/residency.rs

//! The count a `QUERY_RESIDENCY` request answers
//! (services/memmgr/docs/ipc-interface.md § Label 39: `QUERY_RESIDENCY`): the
//! pages of a range of a process's address space in each state memmgr keeps,
//! read from its regions and their chunk tables. The walk reads and writes
//! nothing else: no chunk changes state, no age is touched and no charge
//! moves.

use syscall_abi::PAGE_SIZE;

use crate::arena::{NodeIdx, SlotStore};
use crate::chunk::{ChunkEntry, ChunkState};
use crate::chunk_for;
use crate::index::WordStore;
use crate::ledger::Ledger;

/// Chunks with an entry, and regions with none from where the walk reached
/// them, one `QUERY_RESIDENCY` request visits at most: a tuning value that
/// bounds the request's hold of the ledger lock to a walk of as many slots as
/// a `MAKE_RESIDENT` request that finds nothing to restore. A range past it
/// is counted over several requests.
pub const RESIDENCY_VISITS: u32 = 64;

/// The pages of a range in each state memmgr keeps
/// (services/memmgr/docs/memory-pool.md § Eviction, States, and § Disk tier).
/// A page of a chunk that holds no data is counted in [`Self::unbacked`],
/// whatever the chunk's state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Residency
{
    /// Pages mapped in the process on runs of their own: a resident chunk's,
    /// and a restoring one's, whose pages are counted resident from the
    /// restore's start ([`ChunkEntry::is_evicted`]).
    pub resident: u64,
    /// Pages of a chunk whose eviction is in flight.
    pub evicting: u64,
    /// Pages held raw, waiting for a swap slot.
    pub raw: u64,
    /// Pages held compressed in the store.
    pub compressed: u64,
    /// Pages the swap service is writing to a swap slot.
    pub writing: u64,
    /// Pages held only in a swap slot.
    pub on_disk: u64,
    /// Pages whose bytes failed authentication when read back.
    pub lost: u64,
    /// Pages of a registered region that hold no data of the process's own:
    /// no fault backed them, or, in a memory-object attachment, no write
    /// copied them.
    pub unbacked: u64,
    /// Pages in no registered region.
    pub unregistered: u64,
}

impl Residency
{
    /// Every page counted, in any state.
    #[must_use]
    pub const fn total(&self) -> u64
    {
        self.resident
            .saturating_add(self.evicting)
            .saturating_add(self.raw)
            .saturating_add(self.compressed)
            .saturating_add(self.writing)
            .saturating_add(self.on_disk)
            .saturating_add(self.lost)
            .saturating_add(self.unbacked)
            .saturating_add(self.unregistered)
    }

    /// Count the `pages` pages from page `first` of the chunk whose entry
    /// is `entry`: each page its backed mask names in the chunk's state, and
    /// each other one unbacked. `first + pages` is at most the chunk's page
    /// count.
    pub fn add_chunk(&mut self, entry: &ChunkEntry, first: u32, pages: u32)
    {
        let window = u32::MAX
            .checked_shr(u32::BITS.saturating_sub(pages))
            .unwrap_or(0)
            .checked_shl(first)
            .unwrap_or(0);
        let held = u64::from((u32::from(entry.backed()) & window).count_ones());
        let count = match entry.state()
        {
            ChunkState::Unbacked => &mut self.unbacked,
            ChunkState::Resident | ChunkState::Restoring => &mut self.resident,
            ChunkState::Evicting => &mut self.evicting,
            ChunkState::Raw => &mut self.raw,
            ChunkState::Compressed => &mut self.compressed,
            ChunkState::Writing => &mut self.writing,
            ChunkState::OnDisk => &mut self.on_disk,
            ChunkState::Lost => &mut self.lost,
        };
        *count = count.saturating_add(held);
        self.unbacked = self
            .unbacked
            .saturating_add(u64::from(pages).saturating_sub(held));
    }
}

/// The pages of `[from, to)`, both page-aligned; none when `to` is not
/// above `from`.
const fn pages(from: u64, to: u64) -> u64
{
    to.saturating_sub(from) / PAGE_SIZE
}

impl<S: SlotStore, W: WordStore> Ledger<S, W>
{
    /// Count the pages of `[va, end)` of the process in slot `rec` by state,
    /// in address order, visiting at most [`RESIDENCY_VISITS`] regions or
    /// chunks with an entry: each pass takes the region that holds the walk's
    /// address, or the next above it, counts the pages before it as in no
    /// region, and then counts either the pages from there to the next chunk
    /// with an entry ([`Self::next_chunk_with_entry`]) and that chunk's pages
    /// in the range, or, when none is left, the region's pages to its end or
    /// the range's. So the walk's cost follows the regions and the chunks a
    /// process touched, not the VA it spans. Returns the count and where the
    /// walk stopped: `end` when it counted the whole range, else the page to
    /// count again from; the count holds exactly the pages from `va` to
    /// there. `va` and `end` are page-aligned; a `rec` that holds no record
    /// has every page in no region.
    #[must_use]
    pub fn residency(&self, rec: NodeIdx, va: u64, end: u64) -> (Residency, u64)
    {
        let mut count = Residency::default();
        let mut at = va;
        let mut visits = 0u32;
        while at < end && visits < RESIDENCY_VISITS
        {
            visits = visits.saturating_add(1);
            let found = self
                .region_from(rec, at)
                .filter(|(_, node)| node.region().va_base < end);
            let Some((reg, node)) = found
            else
            {
                count.unregistered = count.unregistered.saturating_add(pages(at, end));
                at = end;
                break;
            };
            count.unregistered = count
                .unregistered
                .saturating_add(pages(at, node.region().va_base));
            at = at.max(node.region().va_base);
            // The region holds `at` and ends above it: `region_from` returns
            // only a region that ends above the address it is given.
            let stop = node
                .region()
                .va_base
                .saturating_add(node.region().len)
                .min(end);
            let next = self.next_chunk_with_entry(reg, at);
            let Some(next) = next
            else
            {
                count.unbacked = count.unbacked.saturating_add(pages(at, stop));
                at = stop;
                continue;
            };
            let (chunk_base, chunk_pages) = chunk_for(&node.region(), next);
            // The chunk holds `at`, or lies above it past chunks with no entry.
            let from = chunk_base.max(at).min(stop);
            count.unbacked = count.unbacked.saturating_add(pages(at, from));
            at = from;
            if at >= stop
            {
                continue;
            }
            let chunk_end = chunk_base
                .saturating_add(u64::from(chunk_pages).saturating_mul(PAGE_SIZE))
                .min(stop);
            let first = pages(chunk_base, at);
            count.add_chunk(
                &self.chunk_at(reg, chunk_base),
                u32::try_from(first).unwrap_or(0),
                u32::try_from(pages(at, chunk_end)).unwrap_or(0),
            );
            at = chunk_end;
        }
        (count, at)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::arena::test_store::VecStore;
    use crate::arena::{FrameDesc, NO_REGION_ID, NODE_NULL};
    use crate::budget::NodeSpec;
    use crate::disk::TAG_BYTES;
    use crate::ledger::Commit;
    use crate::{CHUNK_BYTES, DemandRegion, Evict};

    const BASE: u64 = 0x4000_0000;
    const CHUNK: u64 = CHUNK_BYTES;
    const PAGE: u64 = PAGE_SIZE;

    #[derive(Default)]
    struct VecWords(Vec<u64>);

    impl WordStore for VecWords
    {
        unsafe fn read(&self, i: u64) -> u64
        {
            self.0[usize::try_from(i).unwrap()]
        }

        unsafe fn write(&mut self, i: u64, v: u64)
        {
            let i = usize::try_from(i).unwrap();
            if self.0.len() <= i
            {
                self.0.resize(i + 1, NODE_NULL);
            }
            self.0[i] = v;
        }
    }

    /// A ledger with one process, badge 1, and room in its arena for a few
    /// hundred slots; returns its record slot.
    fn ledger() -> (Ledger<VecStore, VecWords>, NodeIdx)
    {
        let mut l = Ledger::new(
            VecStore::default(),
            VecWords::default(),
            VecWords::default(),
            VecWords::default(),
            |_, _| false,
        );
        for _ in 0..8
        {
            // SAFETY: the test slot store grows on write, so it accepts every
            // index of the page.
            unsafe { l.arena.add_page() };
        }
        // SAFETY: the test word store grows on write, so it accepts every
        // word of the page.
        unsafe { l.index.add_page(&mut l.arena) };
        let rec = l.insert_process(1, NodeSpec::TOP).unwrap();
        (l, rec)
    }

    /// Register `[va_base, va_base + len)` for `rec`; returns its slot.
    fn add(l: &mut Ledger<VecStore, VecWords>, rec: NodeIdx, va_base: u64, len: u64) -> NodeIdx
    {
        let region = DemandRegion {
            va_base,
            len,
            prot: 0,
            evict: Evict::Allowed,
        };
        l.add_region(rec, region, Commit::Uncommitted).unwrap();
        l.region_exact(rec, va_base, len).unwrap()
    }

    /// Back `pages` pages from `va` in the region `reg` of `rec`.
    fn back(l: &mut Ledger<VecStore, VecWords>, rec: NodeIdx, reg: NodeIdx, va: u64, pages: u32)
    {
        let frame = FrameDesc {
            cap_slot: va / PAGE,
            page_count: pages,
            phys_base: va,
            va,
            region_id: NO_REGION_ID,
            charge: NODE_NULL,
        };
        l.back_chunk(rec, reg, frame).unwrap();
    }

    /// The count of a whole chunk whose entry is `entry`.
    fn whole(entry: ChunkEntry) -> Residency
    {
        let mut count = Residency::default();
        count.add_chunk(&entry, 0, 16);
        count
    }

    #[test]
    fn each_page_the_mask_names_counts_in_the_chunks_state_and_the_rest_unbacked()
    {
        assert_eq!(
            whole(ChunkEntry::UNBACKED),
            Residency {
                unbacked: 16,
                ..Residency::default()
            }
        );
        // Pages 2, 3 and 4 hold data.
        let resident = ChunkEntry::UNBACKED.back(2, 3, 5).unwrap();
        let evicting = resident.begin_evict(1).unwrap();
        let compressed = evicting.finish_evict(9).unwrap();
        let raw = evicting.finish_raw().unwrap();
        let writing = compressed.begin_write(7, None).unwrap();
        let writing_raw = raw.begin_write(7, Some([1; TAG_BYTES])).unwrap();
        let on_disk = writing.finish_write().unwrap();
        let lost = on_disk.lose().unwrap();
        let restoring = compressed.begin_restore(8).unwrap();
        let three = |set: fn(&mut Residency) -> &mut u64| {
            let mut want = Residency {
                unbacked: 13,
                ..Residency::default()
            };
            *set(&mut want) = 3;
            want
        };
        assert_eq!(whole(resident), three(|c| &mut c.resident));
        assert_eq!(whole(restoring), three(|c| &mut c.resident));
        assert_eq!(whole(evicting), three(|c| &mut c.evicting));
        assert_eq!(whole(compressed), three(|c| &mut c.compressed));
        assert_eq!(whole(raw), three(|c| &mut c.raw));
        assert_eq!(whole(writing), three(|c| &mut c.writing));
        assert_eq!(whole(writing_raw), three(|c| &mut c.writing));
        assert_eq!(whole(on_disk), three(|c| &mut c.on_disk));
        assert_eq!(whole(lost), three(|c| &mut c.lost));
        let full = ChunkEntry::UNBACKED.back(0, 16, 5).unwrap();
        assert_eq!(whole(full).resident, 16);
    }

    #[test]
    fn a_window_counts_only_its_own_pages_of_the_chunk()
    {
        let entry = ChunkEntry::UNBACKED.back(2, 3, 5).unwrap();
        let mut count = Residency::default();
        count.add_chunk(&entry, 3, 4);
        assert_eq!((count.resident, count.unbacked), (2, 2));
        count.add_chunk(&entry, 0, 2);
        assert_eq!((count.resident, count.unbacked), (2, 4));
        count.add_chunk(&entry, 15, 1);
        count.add_chunk(&entry, 4, 0);
        assert_eq!((count.resident, count.unbacked), (2, 5));
        assert_eq!(count.total(), 7);
    }

    #[test]
    fn the_walk_counts_gaps_regions_and_chunks_whole_and_in_part()
    {
        let (mut l, rec) = ledger();
        let a = add(&mut l, rec, BASE, 4 * CHUNK);
        back(&mut l, rec, a, BASE + CHUNK, 16);
        back(&mut l, rec, a, BASE + 3 * CHUNK + 4 * PAGE, 4);
        // A region whose last chunk is 5 pages.
        let b = add(&mut l, rec, BASE + 8 * CHUNK, 2 * CHUNK + 5 * PAGE);
        back(&mut l, rec, b, BASE + 10 * CHUNK, 3);
        let (va, end) = (BASE - 2 * PAGE, BASE + 12 * CHUNK);
        let (count, stop) = l.residency(rec, va, end);
        assert_eq!(stop, end);
        assert_eq!(
            count,
            Residency {
                resident: 16 + 4 + 3,
                unbacked: 44 + 34,
                unregistered: 2 + 64 + 27,
                ..Residency::default()
            }
        );
        assert_eq!(count.total(), (end - va) / PAGE);
        // A range that starts and ends inside chunks.
        let (va, end) = (BASE + CHUNK + 3 * PAGE, BASE + 3 * CHUNK + 6 * PAGE);
        let (count, stop) = l.residency(rec, va, end);
        assert_eq!(stop, end);
        assert_eq!((count.resident, count.unbacked), (13 + 2, 16 + 4));
        assert_eq!(count.total(), (end - va) / PAGE);
    }

    #[test]
    fn a_range_in_no_region_or_of_no_record_counts_every_page_in_no_region()
    {
        let (mut l, rec) = ledger();
        add(&mut l, rec, BASE, CHUNK);
        let (count, stop) = l.residency(rec, BASE + CHUNK, BASE + 2 * CHUNK);
        assert_eq!(stop, BASE + 2 * CHUNK);
        assert_eq!(
            count,
            Residency {
                unregistered: 16,
                ..Residency::default()
            }
        );
        let (count, stop) = l.residency(NODE_NULL, BASE, BASE + CHUNK);
        assert_eq!((count.unregistered, stop), (16, BASE + CHUNK));
    }

    #[test]
    fn a_walk_the_visit_bound_stops_resumes_at_the_page_it_stopped_at()
    {
        let (mut l, rec) = ledger();
        let bound = u64::from(RESIDENCY_VISITS);
        // As many chunks with an entry as one request visits, then one more.
        let exact = add(&mut l, rec, BASE, bound * CHUNK);
        let over_base = BASE + 2 * bound * CHUNK;
        let over = add(&mut l, rec, over_base, (bound + 1) * CHUNK);
        for c in 0..bound
        {
            back(&mut l, rec, exact, BASE + c * CHUNK, 1);
        }
        for c in 0..=bound
        {
            back(&mut l, rec, over, over_base + c * CHUNK, 1);
        }
        // Exactly the bound: the request counts the whole range.
        let end = BASE + bound * CHUNK;
        let (count, stop) = l.residency(rec, BASE, end);
        assert_eq!(stop, end);
        assert_eq!((count.resident, count.total()), (bound, bound * 16));
        // The bound then a page more: the next request counts that page.
        let (count, stop) = l.residency(rec, BASE, end + PAGE);
        assert_eq!((stop, count.total()), (end, bound * 16));
        let (rest, stop) = l.residency(rec, end, end + PAGE);
        assert_eq!((stop, rest.unregistered, rest.total()), (end + PAGE, 1, 1));
        // One chunk past the bound: two requests, which together count what
        // one walk with no bound would.
        let end = over_base + (bound + 1) * CHUNK;
        let (first, stop) = l.residency(rec, over_base, end);
        assert_eq!(stop, over_base + bound * CHUNK);
        assert_eq!((first.resident, first.total()), (bound, bound * 16));
        let (rest, stop) = l.residency(rec, over_base + bound * CHUNK, end);
        assert_eq!(stop, end);
        assert_eq!((rest.resident, rest.unbacked), (1, 15));
    }
}
