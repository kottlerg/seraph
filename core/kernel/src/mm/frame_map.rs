// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/frame_map.rs

//! Frame map table: per-physical-frame counts of the user leaf mappings that
//! name each frame of RAM, each with the frame's shared-text mark.
//!
//! The invariant the counts keep, the paths that raise and lower them, and the
//! ordering the retype check relies on are defined in
//! `core/kernel/docs/memory-internals.md` § Frame Map Table. The table is the
//! kernel's answer to "is this frame mapped into any address space now", which
//! `cap::retype::retype_allocate` asks before it carves a page into kernel
//! objects (docs/capability-model.md § Typed Memory), and whose per-region sum
//! `SYS_CAP_INFO`'s `CAP_INFO_MEMORY_MAPPINGS` reports to a Memory cap's holder;
//! `SYS_THREAD_WRITE_MEM` reads one frame's count and mark before a text
//! write.
//!
//! Storage is two-level: a table of chunk pointers, one per GiB below the top
//! of DRAM, each naming a 1 MiB buddy block of [`FRAMES_PER_CHUNK`]
//! `AtomicU32` counters that covers that GiB. [`init`] sizes the table from the
//! DRAM span and allocates a chunk for every GiB that holds RAM during Phase 4,
//! before the Phase-7 user-cap drain, so the cost is 8 B per GiB of span plus
//! 1 MiB per GiB of RAM, whatever the machine's size. A frame in a GiB with no
//! chunk (device memory, or a hole between RAM ranges) is untracked: raising or
//! lowering its count does nothing, and it never reads as mapped.

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use crate::mm::PAGE_SIZE;

/// Log2 of the physical span one chunk covers (1 GiB).
const CHUNK_SHIFT: u32 = 30;

/// Counters per chunk: the 4 KiB frames of one GiB.
const FRAMES_PER_CHUNK: usize = 1 << (CHUNK_SHIFT - 12);

/// Buddy order of one chunk's counter block: `FRAMES_PER_CHUNK` four-byte
/// counters fill `2^CHUNK_ORDER` pages exactly.
#[cfg(not(test))]
const CHUNK_ORDER: usize = 8;

// Chunk geometry is an encoding artefact, not a capacity: one GiB of frames is
// exactly one order-`CHUNK_ORDER` buddy block of counters.
#[cfg(not(test))]
const _: () = assert!(FRAMES_PER_CHUNK * 4 == PAGE_SIZE << CHUNK_ORDER);

/// The chunk-table slots covering `[0, dram_top)`: one per GiB the span
/// touches.
#[must_use]
pub fn chunk_slots(dram_top: u64) -> usize
{
    usize::try_from(dram_top.div_ceil(1 << CHUNK_SHIFT)).unwrap_or(usize::MAX)
}

/// The GiB indexes `[first, last]` the non-empty range `[base, base + size)`
/// touches, or `None` for an empty range.
fn chunks_touched(base: u64, size: u64) -> Option<(usize, usize)>
{
    let last_byte = base.checked_add(size.checked_sub(1)?)?;
    Some((
        usize::try_from(base >> CHUNK_SHIFT).ok()?,
        usize::try_from(last_byte >> CHUNK_SHIFT).ok()?,
    ))
}

/// A frame word's shared-text mark: set by a `SYS_MEM_MAP` with
/// `MAP_SHARED_TEXT` while the frame's count is nonzero, and cleared only by
/// the lowering that takes the count to zero.
const SHARED_TEXT: u32 = 1 << 31;

/// A frame word's count field, and its ceiling: a saturated count refuses a
/// further raise.
const COUNT: u32 = SHARED_TEXT - 1;

/// The word a raise leaves: the count one higher, the mark kept; `None` at
/// the ceiling.
fn raised(word: u32) -> Option<u32>
{
    // Below the ceiling the increment stays inside the count field.
    (word & COUNT != COUNT).then(|| word.wrapping_add(1))
}

/// The word a lowering leaves: the count one lower, the mark kept, and the
/// whole word zero when the count falls to zero, so the mark is cleared in
/// the same atomic step; `None` when the count is already zero.
fn lowered(word: u32) -> Option<u32>
{
    match word & COUNT
    {
        0 => None,
        1 => Some(0),
        // The count field is at least 2, so the decrement stays inside it.
        _ => Some(word.wrapping_sub(1)),
    }
}

/// The word a mark leaves: the mark set, the count kept; `None` when the
/// count is zero (a mark never stands on an unmapped frame) or the mark is
/// already set (nothing to store).
fn marked(word: u32) -> Option<u32>
{
    (word & COUNT != 0 && word & SHARED_TEXT == 0).then_some(word | SHARED_TEXT)
}

/// One frame's state as the text-write check reads it, from one load of its
/// word.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameUse
{
    /// User leaf mappings and pins counted on the frame.
    pub mappings: u64,
    /// The frame carries the shared-text mark.
    pub shared_text: bool,
}

impl FrameUse
{
    fn of(word: u32) -> Self
    {
        Self {
            mappings: u64::from(word & COUNT),
            shared_text: word & SHARED_TEXT != 0,
        }
    }
}

/// Per-frame user-mapping counters, chunked per GiB of physical address space.
pub struct FrameMap
{
    /// The chunk table: `slots` pointers, entry `i` covering
    /// `[i << CHUNK_SHIFT, (i + 1) << CHUNK_SHIFT)` and null when that GiB
    /// holds no RAM. Null with `slots == 0` until [`FrameMap::install_table`];
    /// written once during single-threaded Phase 4 and read-only afterwards.
    table: AtomicPtr<AtomicPtr<AtomicU32>>,
    /// Entries of `table`.
    slots: AtomicUsize,
}

impl FrameMap
{
    /// An empty table: every frame untracked.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            table: AtomicPtr::new(core::ptr::null_mut()),
            slots: AtomicUsize::new(0),
        }
    }

    /// Install the chunk table of `slots` entries at `table`.
    ///
    /// # Safety
    /// `table` points at `slots` null `AtomicPtr`s (zeroed memory) that live
    /// for the rest of the kernel's life and nothing else uses; no other CPU
    /// reads the map yet, and no table is installed.
    unsafe fn install_table(&self, table: *mut AtomicPtr<AtomicU32>, slots: usize)
    {
        self.slots.store(slots, Ordering::Relaxed);
        self.table.store(table, Ordering::Release);
    }

    /// The table entry for GiB `index`, or `None` past the table.
    fn slot(&self, index: usize) -> Option<&AtomicPtr<AtomicU32>>
    {
        let table = self.table.load(Ordering::Acquire);
        if table.is_null() || index >= self.slots.load(Ordering::Relaxed)
        {
            return None;
        }
        // SAFETY: a non-null table holds `slots` entries (install_table's
        // contract), and index is below it.
        let entry = unsafe { table.add(index) };
        // SAFETY: entry is a live table entry for the kernel's lifetime
        // (install_table's contract).
        Some(unsafe { &*entry })
    }

    /// Install `counters` as the chunk covering GiB `index`; `false` when the
    /// index is past the table or the GiB already has a chunk.
    ///
    /// # Safety
    /// `counters` points at [`FRAMES_PER_CHUNK`] zeroed `AtomicU32`s that live
    /// for the rest of the kernel's life and nothing else uses; no other CPU
    /// reads the table yet.
    unsafe fn install_chunk(&self, index: usize, counters: *mut AtomicU32) -> bool
    {
        let Some(slot) = self.slot(index)
        else
        {
            return false;
        };
        slot.compare_exchange(
            core::ptr::null_mut(),
            counters,
            Ordering::Release,
            Ordering::Relaxed,
        )
        .is_ok()
    }

    /// Give every GiB that one of `ram` ranges `(base, size)` touches a chunk
    /// from `alloc_chunk`, once each. Returns `Err(())` when `alloc_chunk`
    /// fails; a range past the table is ignored (the table covers DRAM).
    ///
    /// # Safety
    /// Each pointer `alloc_chunk` returns meets [`Self::install_chunk`]'s
    /// contract; the boot thread is alone.
    unsafe fn populate(
        &self,
        ram: impl Iterator<Item = (u64, u64)>,
        mut alloc_chunk: impl FnMut() -> Option<*mut AtomicU32>,
    ) -> Result<(), ()>
    {
        for (base, size) in ram
        {
            let Some((first, last)) = chunks_touched(base, size)
            else
            {
                continue;
            };
            for index in first..=last
            {
                if self
                    .slot(index)
                    .is_none_or(|s| !s.load(Ordering::Relaxed).is_null())
                {
                    continue;
                }
                let counters = alloc_chunk().ok_or(())?;
                // SAFETY: caller's contract; the slot is in range and empty.
                unsafe { self.install_chunk(index, counters) };
            }
        }
        Ok(())
    }

    /// The counter of the frame holding `phys`, or `None` when it is untracked.
    fn counter(&self, phys: u64) -> Option<&AtomicU32>
    {
        let index = usize::try_from(phys >> CHUNK_SHIFT).ok()?;
        let chunk = self.slot(index)?.load(Ordering::Acquire);
        if chunk.is_null()
        {
            return None;
        }
        let slot = ((phys >> 12) as usize) & (FRAMES_PER_CHUNK - 1);
        // SAFETY: a non-null chunk holds FRAMES_PER_CHUNK counters
        // (install_chunk's contract) and slot is in range.
        let counter = unsafe { chunk.add(slot) };
        // SAFETY: counter is a live counter for the kernel's lifetime
        // (install_chunk's contract).
        Some(unsafe { &*counter })
    }

    /// Count one more user leaf mapping of the frame holding `phys`.
    ///
    /// Reaching the count's ceiling, 2^31 - 1, takes as many leaf PTEs naming
    /// one frame, 16 GiB of page tables, and a saturated count refuses the
    /// map, never wraps (docs/limits.md § Kernel: memory management).
    ///
    /// # Errors
    /// `Err(())` when the count is already at its ceiling; nothing changes.
    pub fn raise(&self, phys: u64) -> Result<(), ()>
    {
        let Some(counter) = self.counter(phys)
        else
        {
            return Ok(());
        };
        counter
            .try_update(Ordering::SeqCst, Ordering::SeqCst, raised)
            .map(|_| ())
            .map_err(|_| ())
    }

    /// Mark the frame holding `phys` as shared text, for a `SYS_MEM_MAP`
    /// with `MAP_SHARED_TEXT`. The caller holds a count on the frame (its
    /// pin), so the mark lasts at least until that count is lowered, and
    /// then until the frame's last count is; a frame with no count, which only
    /// a caller breaking that contract presents, is left unmarked. An
    /// untracked frame is never marked, and the text-write check refuses it
    /// for its zero count. Returns whether the frame carries the mark after
    /// the call.
    pub fn mark_shared_text(&self, phys: u64) -> bool
    {
        let Some(counter) = self.counter(phys)
        else
        {
            return false;
        };
        match counter.try_update(Ordering::SeqCst, Ordering::SeqCst, marked)
        {
            Ok(_) => true,
            // Refused: the word was already marked, or had no count.
            Err(word) => word & SHARED_TEXT != 0,
        }
    }

    /// The count and the shared-text mark of the frame holding `phys`, from
    /// one load; an untracked frame reads as no mapping and no mark.
    #[must_use]
    pub fn frame_use(&self, phys: u64) -> FrameUse
    {
        self.counter(phys).map_or_else(FrameUse::default, |c| {
            FrameUse::of(c.load(Ordering::SeqCst))
        })
    }

    /// Count one fewer user leaf mapping of the frame holding `phys`. The
    /// lowering that takes the count to zero clears the frame's shared-text
    /// mark in the same atomic step.
    ///
    /// A count already at zero stays zero; that is an accounting defect (a
    /// removal with no matching raise), reported on the kernel console.
    pub fn lower(&self, phys: u64)
    {
        let Some(counter) = self.counter(phys)
        else
        {
            return;
        };
        if counter
            .try_update(Ordering::SeqCst, Ordering::SeqCst, lowered)
            .is_err()
        {
            report_underflow(phys);
        }
    }

    /// True when any frame of `[phys, phys + len)` has a nonzero count.
    #[must_use]
    pub fn any_mapped(&self, phys: u64, len: u64) -> bool
    {
        frames_of(phys, len).any(|frame| {
            self.counter(frame)
                .is_some_and(|c| c.load(Ordering::SeqCst) & COUNT != 0)
        })
    }

    /// The sum of the counts of every frame of `[phys, phys + len)`, the
    /// shared-text marks left out, saturating at `u64::MAX`; an untracked
    /// frame counts zero.
    #[must_use]
    pub fn mappings_in(&self, phys: u64, len: u64) -> u64
    {
        frames_of(phys, len)
            .filter_map(|frame| self.counter(frame))
            .fold(0, |total, c| {
                total.saturating_add(FrameUse::of(c.load(Ordering::SeqCst)).mappings)
            })
    }
}

/// The base of every frame `[phys, phys + len)` touches, in order; a range
/// past the end of the address space is cut at its end.
fn frames_of(phys: u64, len: u64) -> core::iter::StepBy<core::ops::Range<u64>>
{
    const OFFSET_MASK: u64 = PAGE_SIZE as u64 - 1;
    (phys & !OFFSET_MASK..phys.saturating_add(len)).step_by(PAGE_SIZE)
}

/// Report a count that was already zero. Kept out of line and cold: inlined,
/// its console write would swell [`FrameMap::lower`], on every unmap's path.
#[cfg(not(test))]
#[cold]
#[inline(never)]
fn report_underflow(phys: u64)
{
    crate::kprintln_serial!(
        warn: "mm: frame unmapped with no recorded mapping, phys={:#x}",
        phys
    );
}

#[cfg(test)]
fn report_underflow(_phys: u64)
{
    panic!("frame map count underflow");
}

impl Default for FrameMap
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// The kernel's frame map table.
pub static FRAME_MAP: FrameMap = FrameMap::new();

/// Size the chunk table from `dram_top` (one slot per GiB of span) and
/// allocate and install a zeroed chunk for every GiB a DRAM-typed entry of
/// `memory_map` touches. Fatal when the buddy cannot supply the table or a
/// chunk.
///
/// # Safety
/// The single boot thread, once, after Phase 3 (the table and chunks are
/// zeroed through the direct map) and before the Phase-7 drain and any user
/// mapping.
#[cfg(not(test))]
pub unsafe fn init(
    alloc: &mut crate::mm::BuddyAllocator,
    memory_map: &[boot_protocol::MemoryMapEntry],
    dram_top: u64,
)
{
    let slots = chunk_slots(dram_top);
    if slots == 0
    {
        return;
    }
    let bytes = slots
        .checked_mul(core::mem::size_of::<AtomicPtr<AtomicU32>>())
        .unwrap_or_else(|| crate::fatal("frame_map::init: FRAME_MAP_TABLE overflows"));
    let table =
        crate::sched::alloc_zeroed_slab::<AtomicPtr<AtomicU32>>(bytes, alloc, "FRAME_MAP_TABLE");
    // SAFETY: the slab holds `slots` zeroed (null) pointers owned by the map
    // for the kernel's life; the boot thread is alone.
    unsafe { FRAME_MAP.install_table(table, slots) };
    let ram = memory_map
        .iter()
        .filter(|e| crate::mm::init::is_dram(e.memory_type))
        .map(|e| (e.physical_base, e.size));
    let alloc_chunk = || {
        let phys = alloc.alloc(CHUNK_ORDER)?;
        let virt = crate::mm::paging::phys_to_virt(phys);
        // SAFETY: the block is freshly allocated, owned here for the kernel's
        // life, and reached through the direct map active since Phase 3.
        unsafe { core::ptr::write_bytes(virt as *mut u8, 0, PAGE_SIZE << CHUNK_ORDER) };
        Some(virt as *mut AtomicU32)
    };
    // SAFETY: each chunk is zeroed and permanently owned; the boot thread is alone.
    if unsafe { FRAME_MAP.populate(ram, alloc_chunk) }.is_err()
    {
        crate::fatal("buddy exhausted allocating the frame map table");
    }
}

/// Count one more user leaf mapping of `phys` in [`FRAME_MAP`].
///
/// # Errors
/// `Err(())` when the frame's count is saturated.
pub fn raise(phys: u64) -> Result<(), ()>
{
    FRAME_MAP.raise(phys)
}

/// Count one fewer user leaf mapping of `phys` in [`FRAME_MAP`].
pub fn lower(phys: u64)
{
    FRAME_MAP.lower(phys);
}

/// Mark `phys` as shared text in [`FRAME_MAP`] ([`FrameMap::mark_shared_text`]);
/// whether the frame carries the mark after the call.
pub fn mark_shared_text(phys: u64) -> bool
{
    FRAME_MAP.mark_shared_text(phys)
}

/// The count and shared-text mark of `phys` in [`FRAME_MAP`].
#[must_use]
pub fn frame_use(phys: u64) -> FrameUse
{
    FRAME_MAP.frame_use(phys)
}

/// True when [`FRAME_MAP`] counts a mapping of any frame of `[phys, phys + len)`.
#[must_use]
pub fn any_mapped(phys: u64, len: u64) -> bool
{
    FRAME_MAP.any_mapped(phys, len)
}

/// The sum of [`FRAME_MAP`]'s counts over the frames of `[phys, phys + len)`
/// (`SYS_CAP_INFO` with `CAP_INFO_MEMORY_MAPPINGS`).
#[must_use]
pub fn mappings_in(phys: u64, len: u64) -> u64
{
    FRAME_MAP.mappings_in(phys, len)
}

/// Runs of frames whose leaf mappings a walk has cleared and whose counts are
/// lowered only once the TLB invalidation covering those leaves is complete
/// (`core/kernel/docs/memory-internals.md` § Frame Map Table).
pub struct ReleaseBatch
{
    /// `(first frame, frame count)` runs of physically contiguous frames.
    runs: [(u64, u64); RELEASE_RUNS],
    len: usize,
}

impl Default for ReleaseBatch
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// Runs one [`ReleaseBatch`] holds before its owner must invalidate and drain.
/// A full batch never fails a walk: `AddressSpace::batch_cleared_frame`
/// invalidates, drains and pushes again, so the size only sets the round count.
const RELEASE_RUNS: usize = 16;

impl ReleaseBatch
{
    /// An empty batch.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            runs: [(0, 0); RELEASE_RUNS],
            len: 0,
        }
    }

    /// Add `phys`, extending the last run when `phys` follows it. Returns
    /// `false`, adding nothing, when it would need a new run and the batch is
    /// full.
    pub fn push(&mut self, phys: u64) -> bool
    {
        let p = PAGE_SIZE as u64;
        if let Some(last) = self.len.checked_sub(1).and_then(|i| self.runs.get_mut(i))
            && last
                .1
                .checked_mul(p)
                .and_then(|bytes| last.0.checked_add(bytes))
                == Some(phys)
        {
            // A run counts frames of the address space, far below the
            // saturation point.
            last.1 = last.1.saturating_add(1);
            return true;
        }
        let Some(run) = self.runs.get_mut(self.len)
        else
        {
            return false;
        };
        *run = (phys, 1);
        // The slot was below RELEASE_RUNS, so the length stays within it.
        self.len = self.len.saturating_add(1);
        true
    }

    /// Lower every batched frame's count in `map` and empty the batch.
    pub fn release_into(&mut self, map: &FrameMap)
    {
        let p = PAGE_SIZE as u64;
        for &(first, count) in self.runs.iter().take(self.len)
        {
            // `push` extends a run only to a frame whose address it computed
            // without overflow, so no frame of a run wraps.
            for i in 0..count
            {
                map.lower(first.wrapping_add(i.wrapping_mul(p)));
            }
        }
        self.len = 0;
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const P: u64 = PAGE_SIZE as u64;

    /// A leaked, zeroed host chunk of counters.
    fn host_chunk() -> *mut AtomicU32
    {
        let counters: &'static mut [AtomicU32] = Box::leak(
            (0..FRAMES_PER_CHUNK)
                .map(|_| AtomicU32::new(0))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        counters.as_mut_ptr()
    }

    /// A map whose table spans `slots` GiB, every chunk empty.
    fn map_of(slots: usize) -> &'static FrameMap
    {
        let map: &'static FrameMap = Box::leak(Box::new(FrameMap::new()));
        let table: &'static mut [AtomicPtr<AtomicU32>] = Box::leak(
            (0..slots)
                .map(|_| AtomicPtr::new(core::ptr::null_mut()))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
        // SAFETY: null entries leaked for the test's life, used only via `map`.
        unsafe { map.install_table(table.as_mut_ptr(), slots) };
        map
    }

    /// A map spanning 2 GiB whose chunk 1 (physical GiB 1) is backed.
    fn table_with_gib_one() -> &'static FrameMap
    {
        let map = map_of(2);
        // SAFETY: zeroed, leaked for the test's life, used only through `map`.
        assert!(unsafe { map.install_chunk(1, host_chunk()) });
        map
    }

    const GIB: u64 = 1 << 30;

    // Defect caught: a fixed table length (the former 256 GiB) refusing DRAM
    // past it, or a chunk allocated for a hole between RAM ranges.
    #[test]
    fn population_gives_a_chunk_to_each_ram_gib_and_none_to_holes()
    {
        let slots = chunk_slots(600 * GIB);
        assert_eq!(slots, 600);
        let map = map_of(slots);
        let mut allocated = 0;
        // RAM in GiB 0, GiBs 1-2 (a range straddling them, twice), and GiB 599.
        let ram = [
            (0, GIB / 2),
            (GIB + GIB / 2, GIB),
            (GIB + GIB / 2, GIB),
            (599 * GIB, GIB),
        ];
        // SAFETY: host chunks are zeroed and leaked.
        unsafe {
            map.populate(ram.into_iter(), || {
                allocated += 1;
                Some(host_chunk())
            })
        }
        .unwrap();
        assert_eq!(allocated, 4, "GiBs 0, 1, 2 and 599, each once");
        map.raise(599 * GIB + P).unwrap();
        assert!(
            map.any_mapped(599 * GIB + P, P),
            "a frame past 256 GiB is tracked"
        );
        map.raise(300 * GIB).unwrap();
        assert!(!map.any_mapped(300 * GIB, P), "a hole GiB is untracked");
    }

    // Defect caught: a frame walk that misses the frame a range starts in, or
    // steps past the end of the address space and wraps to frame 0.
    #[test]
    fn frames_of_lists_each_touched_frame_and_stops_at_the_end()
    {
        let frames: Vec<u64> = frames_of(P + 10, P).collect();
        assert_eq!(frames, [P, 2 * P]);
        assert_eq!(frames_of(P, 0).count(), 0);
        let last = !(P - 1);
        let frames: Vec<u64> = frames_of(last + 10, 4 * P).collect();
        assert_eq!(frames, [last]);
    }

    #[test]
    fn a_failed_chunk_allocation_fails_population()
    {
        let map = map_of(1);
        // SAFETY: no chunk is installed.
        let populated = unsafe { map.populate([(0, GIB)].into_iter(), || None) };
        assert_eq!(populated, Err(()));
    }

    #[test]
    fn a_mapping_is_seen_until_its_last_removal()
    {
        let map = table_with_gib_one();
        let frame = (1 << 30) + 5 * P;
        map.raise(frame).unwrap();
        map.raise(frame).unwrap();
        map.lower(frame);
        assert!(map.any_mapped(frame, P));
        assert!(
            map.any_mapped(frame - 3 * P, 4 * P),
            "a range reaching the frame"
        );
        assert!(!map.any_mapped(frame + P, 8 * P), "a range past the frame");
        map.lower(frame);
        assert!(!map.any_mapped(frame, P));
    }

    #[test]
    fn mappings_in_sums_every_frame_of_the_range()
    {
        let map = table_with_gib_one();
        let base = 1 << 30;
        map.raise(base).unwrap();
        map.raise(base + 2 * P).unwrap();
        map.raise(base + 2 * P).unwrap();
        assert_eq!(map.mappings_in(base, 3 * P), 3);
        assert_eq!(map.mappings_in(base + P, P), 0, "a frame with no mapping");
        assert_eq!(
            map.mappings_in(base - P, 2 * P),
            1,
            "an untracked frame below the chunk counts zero"
        );
    }

    #[test]
    fn frames_without_a_chunk_are_untracked()
    {
        let map = table_with_gib_one();
        map.raise(5 * P).unwrap();
        map.raise(!(P - 1)).unwrap();
        assert!(!map.any_mapped(5 * P, P));
        // A removal of an untracked frame is not an underflow.
        map.lower(5 * P);
    }

    #[test]
    fn a_saturated_count_refuses_another_mapping()
    {
        let map = table_with_gib_one();
        let frame = 1 << 30;
        // Saturated with and without the mark: the ceiling is the count
        // field's, and the mark is not taken for count.
        for word in [COUNT, COUNT | SHARED_TEXT]
        {
            map.counter(frame).unwrap().store(word, Ordering::SeqCst);
            assert_eq!(map.raise(frame), Err(()));
            assert_eq!(map.counter(frame).unwrap().load(Ordering::SeqCst), word);
        }
        // One below it, a raise reaches the ceiling and leaves the mark alone.
        map.counter(frame)
            .unwrap()
            .store((COUNT - 1) | SHARED_TEXT, Ordering::SeqCst);
        map.raise(frame).unwrap();
        assert_eq!(
            map.frame_use(frame),
            FrameUse {
                mappings: u64::from(COUNT),
                shared_text: true
            }
        );
    }

    // Defect caught: a mark that a later lowering clears while the frame is
    // still mapped (a shared image page then takes a text write), or one that
    // outlives the frame's last mapping (the frame's next, private use refuses
    // its breakpoints).
    #[test]
    fn a_mark_lasts_until_the_last_mapping_goes_and_goes_with_it()
    {
        let map = table_with_gib_one();
        let frame = 1 << 30;
        map.raise(frame).unwrap();
        map.raise(frame).unwrap();
        assert!(map.mark_shared_text(frame));
        map.lower(frame);
        assert_eq!(
            map.frame_use(frame),
            FrameUse {
                mappings: 1,
                shared_text: true
            }
        );
        map.lower(frame);
        assert_eq!(map.frame_use(frame), FrameUse::default());
        map.raise(frame).unwrap();
        assert_eq!(
            map.frame_use(frame),
            FrameUse {
                mappings: 1,
                shared_text: false
            },
            "the frame's next mapping starts unmarked"
        );
    }

    // Defect caught: a mark set on a frame no mapping counts, which would
    // then stand on the frame's next, unrelated use; or a mark on a frame the
    // table does not track reported as set.
    #[test]
    fn a_mark_needs_a_counted_frame()
    {
        let map = table_with_gib_one();
        let frame = 1 << 30;
        assert!(!map.mark_shared_text(frame));
        assert_eq!(map.frame_use(frame), FrameUse::default());
        assert!(!map.mark_shared_text(5 * P), "an untracked frame");
        assert_eq!(map.frame_use(5 * P), FrameUse::default());
    }

    // Defect caught: a reader that takes the mark for count, so that a marked
    // frame mapped once sums 2^31 + 1 mappings, or a retype reads a frame
    // whose mappings are gone as mapped.
    #[test]
    fn the_count_readers_ignore_the_mark()
    {
        let map = table_with_gib_one();
        let base = 1 << 30;
        map.raise(base).unwrap();
        map.raise(base + P).unwrap();
        assert!(map.mark_shared_text(base));
        assert_eq!(map.mappings_in(base, 2 * P), 2);
        map.lower(base);
        assert!(!map.any_mapped(base, P));
        assert_eq!(map.mappings_in(base, 2 * P), 1);
    }

    /// One step of a mapper in [`every_interleaving_keeps_a_held_mark`].
    #[derive(Clone, Copy)]
    enum Step
    {
        Raise,
        Mark,
        Lower,
    }

    /// A mapper of one frame: its steps, how many it has taken, the counts it
    /// holds, and whether it holds a mapping made by a marking map.
    #[derive(Clone, Copy)]
    struct Mapper
    {
        steps: &'static [Step],
        next: usize,
        held: u32,
        marked_hold: bool,
    }

    /// A `SYS_MEM_MAP` with `MAP_SHARED_TEXT` and its later unmap: pin,
    /// mark, leaf, unpin, unmap.
    const FLAGGED: &[Step] = &[
        Step::Raise,
        Step::Mark,
        Step::Raise,
        Step::Lower,
        Step::Lower,
    ];
    /// The same map without the flag.
    const UNFLAGGED: &[Step] = &[Step::Raise, Step::Raise, Step::Lower, Step::Lower];
    /// The last unmap of a mapping that exists when the run starts.
    const LAST_UNMAP: &[Step] = &[Step::Lower];

    /// Take every interleaving of `mappers`' remaining steps from the frame's
    /// current word, checking the lifetime model after each step; returns the
    /// interleavings taken.
    fn explore(map: &FrameMap, frame: u64, mappers: &mut [Mapper]) -> u64
    {
        let word = map.counter(frame).unwrap().load(Ordering::SeqCst);
        let mut taken = 0;
        for i in 0..mappers.len()
        {
            let before = mappers[i];
            let Some(&step) = before.steps.get(before.next)
            else
            {
                continue;
            };
            let m = &mut mappers[i];
            m.next += 1;
            match step
            {
                Step::Raise =>
                {
                    map.raise(frame).unwrap();
                    m.held += 1;
                }
                Step::Mark =>
                {
                    assert!(map.mark_shared_text(frame), "a mapper's pin holds a count");
                    m.marked_hold = true;
                }
                Step::Lower =>
                {
                    map.lower(frame);
                    m.held -= 1;
                    m.marked_hold &= m.held != 0;
                }
            }
            let now = map.frame_use(frame);
            let held: u32 = mappers.iter().map(|m| m.held).sum();
            assert_eq!(now.mappings, u64::from(held), "the count is every hold");
            assert!(
                !now.shared_text || held != 0,
                "a mark stands only on a held frame"
            );
            if mappers.iter().any(|m| m.marked_hold)
            {
                assert!(
                    now.shared_text,
                    "a marked mapping still held reads unmarked"
                );
            }
            taken += explore(map, frame, mappers);
            mappers[i] = before;
            map.counter(frame).unwrap().store(word, Ordering::SeqCst);
        }
        taken.max(1)
    }

    // The lifetime model (core/kernel/docs/memory-internals.md § Frame Map
    // Table, Shared-text mark): each raise, mark and lowering is one atomic
    // step on the frame's word, so every concurrent run of them is one of
    // these orders. Two marking maps, or a marking and an unmarking one, race
    // the last unmap of an older mapping, marked or not. Defect caught: any order in which a
    // frame a marking map still holds reads unmarked (a lowering that clears
    // the mark early, a mark lost to a racing fall to zero), or a mark left
    // on a frame no mapping holds.
    #[test]
    fn every_interleaving_keeps_a_held_mark()
    {
        let map = table_with_gib_one();
        let frame = 1 << 30;
        let mapper = |steps| Mapper {
            steps,
            next: 0,
            held: 0,
            marked_hold: false,
        };
        for older_marked in [false, true]
        {
            let older = Mapper {
                held: 1,
                marked_hold: older_marked,
                ..mapper(LAST_UNMAP)
            };
            let word = if older_marked { 1 | SHARED_TEXT } else { 1 };
            map.counter(frame).unwrap().store(word, Ordering::SeqCst);
            // Two marking maps, then a marking and an unmarking one, each
            // beside the older mapping's last unmap: 11! / (5! 5! 1!) and
            // 10! / (5! 4! 1!) orders of their steps.
            for (second, orders) in [(FLAGGED, 2772), (UNFLAGGED, 1260)]
            {
                map.counter(frame).unwrap().store(word, Ordering::SeqCst);
                let mut mappers = [mapper(FLAGGED), mapper(second), older];
                assert_eq!(explore(map, frame, &mut mappers), orders);
                assert_eq!(
                    map.frame_use(frame).mappings,
                    1,
                    "the start word is restored"
                );
            }
            map.counter(frame).unwrap().store(0, Ordering::SeqCst);
        }
    }

    #[test]
    #[should_panic(expected = "underflow")]
    fn removing_an_unrecorded_mapping_is_an_underflow()
    {
        table_with_gib_one().lower(1 << 30);
    }

    #[test]
    fn a_release_batch_coalesces_runs_and_lowers_each_frame()
    {
        let map = table_with_gib_one();
        let base = 1 << 30;
        let frames = [base, base + P, base + 2 * P, base + 9 * P];
        let mut batch = ReleaseBatch::new();
        for &f in &frames
        {
            map.raise(f).unwrap();
            assert!(batch.push(f));
        }
        assert_eq!(batch.len, 2, "three contiguous frames form one run");
        batch.release_into(map);
        assert!(!map.any_mapped(base, 10 * P));
        assert_eq!(batch.len, 0);
    }

    #[test]
    fn a_full_release_batch_refuses_a_new_run()
    {
        let mut batch = ReleaseBatch::new();
        for i in 0..RELEASE_RUNS as u64
        {
            assert!(batch.push((1 << 30) + 2 * i * P));
        }
        let last = (1 << 30) + 2 * (RELEASE_RUNS as u64 - 1) * P;
        assert!(
            batch.push(last + P),
            "extending the last run needs no new run"
        );
        assert!(!batch.push(last + 3 * P));
    }
}

#[cfg(kani)]
mod proofs
{
    use super::{COUNT, SHARED_TEXT, lowered, marked, raised};

    /// The word invariant: a mark stands only on a nonzero count.
    fn sound(word: u32) -> bool
    {
        word & SHARED_TEXT == 0 || word & COUNT != 0
    }

    // Every word: a raise adds one to the count and keeps the mark, and is
    // refused exactly at the ceiling; no input loops, so no unwind bound.
    #[kani::proof]
    fn a_raise_counts_one_more_and_keeps_the_mark()
    {
        let word: u32 = kani::any();
        match raised(word)
        {
            None => assert_eq!(word & COUNT, COUNT),
            Some(next) =>
            {
                assert_eq!(next & COUNT, (word & COUNT) + 1);
                assert_eq!(next & SHARED_TEXT, word & SHARED_TEXT);
                assert!(!sound(word) || sound(next));
            }
        }
    }

    // Every word: a lowering takes one from the count, keeps the mark while
    // the count stays nonzero, and clears the whole word at the fall to zero;
    // it is refused exactly at a zero count.
    #[kani::proof]
    fn a_lowering_clears_the_mark_only_with_the_last_count()
    {
        let word: u32 = kani::any();
        match lowered(word)
        {
            None => assert_eq!(word & COUNT, 0),
            Some(next) =>
            {
                assert_eq!(next & COUNT, (word & COUNT) - 1);
                if next & COUNT == 0
                {
                    assert_eq!(next, 0);
                }
                else
                {
                    assert_eq!(next & SHARED_TEXT, word & SHARED_TEXT);
                }
                assert!(sound(next));
            }
        }
    }

    // Every word: a mark sets the mark and keeps the count, and is refused
    // exactly on a zero count or a word already marked.
    #[kani::proof]
    fn a_mark_sets_only_the_mark_on_a_counted_frame()
    {
        let word: u32 = kani::any();
        match marked(word)
        {
            None => assert!(word & COUNT == 0 || word & SHARED_TEXT != 0),
            Some(next) =>
            {
                assert_eq!(next & COUNT, word & COUNT);
                assert_ne!(next & SHARED_TEXT, 0);
                assert!(sound(next));
            }
        }
    }
}
