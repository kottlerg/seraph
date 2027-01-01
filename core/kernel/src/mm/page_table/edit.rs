// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/page_table/edit.rs

//! The one path by which a user address space's tables change.
//!
//! An [`Edit`] covers one page or one piece of a span. It takes the space's
//! lock, writes the entries, and records what it then owes: the invalidation
//! ([`Owed`]) and the frames whose counts fall ([`ReleaseBatch`]). It settles
//! both when it ends, however it ends, so no caller can forget a flush; and a
//! frame leaves only against a [`Flushed`], which only a settled debt gives, so
//! none is released before its flush. The functions of
//! [`UserTables`] that change a table are private to the parent module, which
//! leaves this path the only one
//! (core/kernel/docs/memory-internals.md § Edits of an Address Space).

use core::mem::ManuallyDrop;
use core::ops::Deref;

use super::in_flight::Recorded;
use super::{GROUP_BYTES, PAGE, Root, SpansInFlight, TableFrames, UserTables, WarmLargeLeaf};
use crate::arch::current::paging::{CACHES_NOT_PRESENT_ENTRIES, VA_INVAL_DROPS_TABLE_CACHES};
use crate::mm::PAGE_SIZE;
use crate::mm::paging::{
    EmptyTables, LARGE_PAGE_SIZE, LeafGrant, MapOutcome, PageFlags, PagingError,
};

/// Largest span (in 4 KiB pages) invalidated page by page rather than by a full
/// flush. Each per-VA invalidation walks the TLB's tags, while a full flush
/// costs one refill of the CPU's working set: above a few dozen pages the
/// refill is cheaper (Linux's x86 `tlb_single_page_flush_ceiling` analogue
/// is 33).
const RANGE_FLUSH_CEILING_PAGES: usize = 32;

/// Runs the [`ReleaseBatch`] of a piece holds before the edit must invalidate
/// and drain it. A full batch never fails an edit, so the size only sets the
/// round count.
const RELEASE_RUNS: usize = 16;

/// Most 2 MiB windows one [`Edit::promote`] examines: it bounds the time the
/// hold of the lock keeps other writers of the space waiting, and the replaced
/// tables one invalidation covers.
pub const PROMOTE_BATCH: usize = 16;

/// An address space an [`Edit`] changes: its lock, its root, the translations
/// CPUs cache of it, and the counts of the frames it maps.
///
/// # Safety
/// [`root`](Self::root) is the space's live root, and the lock excludes every
/// other edit and every walk that relies on it. When
/// [`flush_here`](Self::flush_here) or [`invalidate`](Self::invalidate)
/// returns, each CPU it covers has dropped what the [`Flush`] names.
/// [`in_flight`](Self::in_flight) is the same record on each call, and no other
/// space's.
pub unsafe trait Edited
{
    /// Disable preemption on this CPU, which each call of the others but
    /// [`raise`](Self::raise) and [`lower`](Self::lower) requires.
    fn enter(&self);

    /// Undo one [`enter`](Self::enter).
    fn leave(&self);

    /// Take the lock of the space's tables.
    fn lock(&self);

    /// Release the lock.
    fn unlock(&self);

    /// The spans of the edits that changed what another CPU can cache and
    /// released the lock with the invalidation still to come.
    fn in_flight(&self) -> &SpansInFlight;

    /// The root table.
    fn root(&self) -> Root<'_>;

    /// Count one more leaf that maps the frame `phys`.
    ///
    /// # Errors
    /// `Err(())` when the frame's count is saturated.
    fn raise(&self, phys: u64) -> Result<(), ()>;

    /// Count one leaf fewer that maps the frame `phys`.
    fn lower(&self, phys: u64);

    /// Drop this CPU's translation of the page `va`, whether or not it runs the
    /// space.
    fn flush_page(&self, va: u64);

    /// Drop what `flush` names on this CPU, if it runs the space. Other CPUs
    /// are told nothing.
    fn flush_here(&self, flush: Flush);

    /// Drop what `flush` names on each CPU of `cpus` that runs the space, and
    /// make every other CPU drop it before it runs the space again.
    fn invalidate(&self, flush: Flush, cpus: Cpus);
}

/// The CPUs an invalidation covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cpus
{
    /// Every CPU but this one, which a one-page edit has flushed itself.
    Others,
    /// Every CPU.
    All,
}

/// What an invalidation drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flush
{
    /// The leaf translation of one page.
    Leaf(u64),
    /// The leaf translations of `pages` pages from `base`, and, where a per-VA
    /// invalidation drops them ([`VA_INVAL_DROPS_TABLE_CACHES`]), the cached
    /// entries above them.
    Pages
    {
        /// The first page.
        base: u64,
        /// The page count.
        pages: usize,
    },
    /// Every translation of the space, and every cached entry above a leaf.
    Space,
}

/// What an edit has changed that CPUs may still cache, each covering the ones
/// before it, except that no edit owes both [`LeavesHere`](Self::LeavesHere), a
/// piece's, and [`LeavesElsewhere`](Self::LeavesElsewhere), a one-page edit's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Owed
{
    /// Nothing.
    Nothing,
    /// Leaves of the span on this CPU. Another CPU that still caches one is
    /// refused an access at worst, and its page fault handler retries it.
    LeavesHere,
    /// Leaves of the span on every other CPU, already flushed on this one.
    LeavesElsewhere,
    /// Leaves of the span.
    Leaves,
    /// Leaves of the span, and entries that named tables now freed.
    Tables,
    /// A table outside the span's own leaves: a promotion's or a split's.
    Space,
}

/// What a per-VA invalidation drops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PerVa
{
    /// The address's leaf translation alone.
    Leaf,
    /// That, and every cached entry of the space that names a table.
    LeafAndTables,
}

impl PerVa
{
    /// This architecture's.
    const HERE: Self = if VA_INVAL_DROPS_TABLE_CACHES
    {
        Self::LeafAndTables
    }
    else
    {
        Self::Leaf
    };
}

/// The invalidation that covers `owed` over the `pages` pages from `base`, where
/// a per-VA one drops `per_va`.
///
/// A freed table takes the ranged form only where a per-VA invalidation also
/// drops the cached entries that name tables. x86-64's `invlpg` does; a RISC-V
/// fence for an address need only drop leaf entries.
#[inline]
fn flush_for(owed: Owed, base: u64, pages: usize, per_va: PerVa) -> Flush
{
    let ranged = match owed
    {
        Owed::Space => false,
        Owed::Tables => per_va == PerVa::LeafAndTables,
        Owed::Nothing | Owed::LeavesHere | Owed::LeavesElsewhere | Owed::Leaves => true,
    };
    if !ranged || pages > RANGE_FLUSH_CEILING_PAGES
    {
        Flush::Space
    }
    else if pages == 1 && owed != Owed::Tables
    {
        Flush::Leaf(base)
    }
    else
    {
        Flush::Pages { base, pages }
    }
}

/// Proof that no CPU caches a translation an edit has replaced: what a frame's
/// release, or a replaced table's reuse, takes. Only [`Debt::settle`] makes one.
pub struct Flushed(());

impl Flushed
{
    /// The proof for a tree no CPU runs, which a host test of the walks edits.
    #[cfg(test)]
    pub(super) fn of_no_cpu() -> Self
    {
        Self(())
    }
}

/// Make the invalidation `owed` for the `pages` pages from `base`.
#[expect(
    clippy::inline_always,
    reason = "a one-page edit is straight code only when the extent of its invalidation is a constant"
)]
#[inline(always)]
fn invalidate<S: Edited>(space: &S, owed: Owed, base: u64, pages: usize)
{
    let cpus = if owed == Owed::LeavesElsewhere
    {
        Cpus::Others
    }
    else
    {
        Cpus::All
    };
    space.invalidate(flush_for(owed, base, pages, PerVa::HERE), cpus);
}

/// [`invalidate`] for an edit the space does not record: one that settles under
/// the lock, that owes for what it found alone, or that owes this CPU alone. Out
/// of line, since a one-page edit seldom gets here.
#[inline(never)]
fn invalidate_unrecorded<S: Edited>(space: &S, owed: Owed, base: u64, pages: usize)
{
    if owed == Owed::LeavesHere
    {
        space.flush_here(flush_for(owed, base, pages, PerVa::HERE));
    }
    else
    {
        invalidate(space, owed, base, pages);
    }
}

/// [`invalidate`] for an edit that recorded its span as `recorded` while another
/// span was in flight. Out of line, since a one-page edit seldom gets here.
#[inline(never)]
fn invalidate_beside<S: Edited>(space: &S, owed: Owed, base: u64, pages: usize, recorded: Recorded)
{
    invalidate(space, owed, base, pages);
    space.in_flight().done(recorded);
}

/// The invalidation an edit of the `pages` pages from `base` owes.
struct Debt<'a, S>
{
    space: &'a S,
    base: u64,
    pages: usize,
    owed: Owed,
    /// The span in the space's record ([`Edited::in_flight`]), once the edit
    /// has released the lock owing.
    recorded: Option<Recorded>,
}

impl<S: Edited> Debt<'_, S>
{
    /// Owe `what` too.
    #[inline]
    fn owe(&mut self, what: Owed)
    {
        debug_assert!(
            !matches!(
                (self.owed, what),
                (Owed::LeavesHere, Owed::LeavesElsewhere)
                    | (Owed::LeavesElsewhere, Owed::LeavesHere)
            ),
            "neither covers the other"
        );
        self.owed = self.owed.max(what);
    }

    /// Make the invalidation owed, if any.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn settle(&mut self) -> Flushed
    {
        // An edit the space records always owes. Split on that first, so that the
        // edit that changed a page, the common one, is straight code.
        if let Some(recorded) = self.recorded.take()
        {
            if matches!(recorded, Recorded::First)
            {
                invalidate(self.space, self.owed, self.base, self.pages);
                self.space.in_flight().done(Recorded::First);
            }
            else
            {
                invalidate_beside(self.space, self.owed, self.base, self.pages, recorded);
            }
            self.owed = Owed::Nothing;
        }
        else if self.owed != Owed::Nothing
        {
            invalidate_unrecorded(self.space, self.owed, self.base, self.pages);
            self.owed = Owed::Nothing;
        }
        Flushed(())
    }

    /// Put the frame `phys`, whose leaf is cleared or replaced and its
    /// invalidation owed, in `batch`. A full batch is first drained behind the
    /// invalidation owed so far, which covers this leaf too.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn release_later<B: Batch>(&mut self, batch: &mut B, phys: u64)
    {
        if !batch.push(phys)
        {
            let flushed = self.settle();
            batch.release(flushed, |phys| self.space.lower(phys));
            let _ = batch.push(phys);
        }
    }
}

/// Frames whose leaves an edit has cleared or replaced, and whose counts fall
/// once the invalidation of those leaves is complete
/// (core/kernel/docs/memory-internals.md § Frame Map Table).
pub trait Batch
{
    /// Whether it is the batch of a one-page edit, which drops this CPU's
    /// translation of its page itself. A piece leaves that to its settling.
    const ONE_PAGE: bool;

    /// An empty batch.
    fn new() -> Self;

    /// Add `phys`. Returns `false`, adding nothing, when the batch is full.
    fn push(&mut self, phys: u64) -> bool;

    /// Pass each frame to `lower` and empty the batch.
    fn release(&mut self, flushed: Flushed, lower: impl FnMut(u64));
}

/// The batch of a one-page edit, which replaces one frame at most.
pub struct OneFrame(Option<u64>);

impl Batch for OneFrame
{
    const ONE_PAGE: bool = true;

    #[inline]
    fn new() -> Self
    {
        Self(None)
    }

    #[inline]
    fn push(&mut self, phys: u64) -> bool
    {
        let empty = self.0.is_none();
        if empty
        {
            self.0 = Some(phys);
        }
        empty
    }

    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn release(&mut self, _: Flushed, mut lower: impl FnMut(u64))
    {
        if let Some(phys) = self.0.take()
        {
            lower(phys);
        }
    }
}

/// The batch of a piece: runs of physically contiguous frames.
pub struct ReleaseBatch<const RUNS: usize>
{
    /// `(first frame, frame count)` runs of physically contiguous frames.
    runs: [(u64, u64); RUNS],
    len: usize,
}

impl<const RUNS: usize> Batch for ReleaseBatch<RUNS>
{
    const ONE_PAGE: bool = false;

    fn new() -> Self
    {
        Self {
            runs: [(0, 0); RUNS],
            len: 0,
        }
    }

    // `phys` extends the last run when it follows it, and needs a new one
    // otherwise.
    #[inline]
    fn push(&mut self, phys: u64) -> bool
    {
        if let Some(last) = self.len.checked_sub(1).and_then(|i| self.runs.get_mut(i))
            && last
                .1
                .checked_mul(PAGE)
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
        // The slot was below RUNS, so the length stays within it.
        self.len = self.len.saturating_add(1);
        true
    }

    #[inline]
    fn release(&mut self, _: Flushed, mut lower: impl FnMut(u64))
    {
        for &(first, count) in self.runs.iter().take(self.len)
        {
            // `push` extends a run only to a frame whose address it computed
            // without overflow, so no frame of a run wraps.
            for i in 0..count
            {
                lower(first.wrapping_add(i.wrapping_mul(PAGE)));
            }
        }
        self.len = 0;
    }
}

/// A space's tables under its lock, released on drop.
struct Locked<'a, S: Edited, F>
{
    space: &'a S,
    tables: UserTables<'a, F>,
}

impl<'a, S: Edited, F> Deref for Locked<'a, S, F>
{
    type Target = UserTables<'a, F>;

    #[inline]
    fn deref(&self) -> &Self::Target
    {
        &self.tables
    }
}

impl<S: Edited, F> Drop for Locked<'_, S, F>
{
    #[inline]
    fn drop(&mut self)
    {
        self.space.unlock();
    }
}

/// One edit of a user address space, over one page
/// ([`map_page`](Edit::map_page), [`protect_page`](Edit::protect_page),
/// [`unmap_page`](Edit::unmap_page)) or one piece of a span
/// ([`piece`](Edit::piece)).
///
/// [`map`](Edit::map), [`map_group`](Edit::map_group) and
/// [`protect`](Edit::protect) take the lock for one step each and may follow one
/// another in a piece; each other function is the whole of its edit. However an
/// edit ends, it then settles what it owes: the invalidation first, then, with
/// preemption enabled again, the counts of the frames whose leaves went.
/// Preemption is disabled from the start to that point, as a shootdown requires,
/// so an edit opens no interrupt window.
///
/// `B` is the release batch: one page replaces one frame at most, so its batch
/// never fills. It also tells a one-page edit from a piece ([`Batch::ONE_PAGE`]).
pub struct Edit<'a, S: Edited, F: TableFrames, B: Batch = ReleaseBatch<RELEASE_RUNS>>
{
    debt: Debt<'a, S>,
    frames: &'a F,
    /// None until a leaf goes, so that an edit that replaces none never clears
    /// a batch.
    replaced: Option<B>,
}

impl<'a, S: Edited, F: TableFrames> Edit<'a, S, F, OneFrame>
{
    /// Map the page `va` as [`map`](Edit::map) does.
    ///
    /// # Errors
    /// As [`map`](Edit::map)'s.
    ///
    /// # Safety
    /// As [`Edit::piece`]'s for the page `va`, and [`map`](Edit::map)'s for
    /// `phys`.
    #[inline]
    pub unsafe fn map_page(
        space: &'a S,
        frames: &'a F,
        va: u64,
        phys: u64,
        flags: PageFlags,
        grant: LeafGrant,
    ) -> Result<(), ()>
    {
        let mut edit = Self::begin(space, frames, va, 1);
        // SAFETY: va is the edit's page; the frame is the caller's.
        let mapped = unsafe { edit.map(va, phys, flags, grant) };
        edit.finish();
        mapped
    }

    /// Give the page `va` the rights of `flags` as [`protect`](Edit::protect)
    /// does.
    ///
    /// # Errors
    /// As [`protect`](Edit::protect)'s.
    ///
    /// # Safety
    /// As [`Edit::piece`]'s, for the page `va`.
    #[inline]
    pub unsafe fn protect_page(
        space: &'a S,
        frames: &'a F,
        va: u64,
        flags: PageFlags,
    ) -> Result<bool, PagingError>
    {
        let mut edit = Self::begin(space, frames, va, 1);
        // SAFETY: va is the edit's page.
        let protected = unsafe { edit.protect(va, flags) };
        edit.finish();
        protected
    }

    /// Unmap the page `va`, demoting a large leaf that maps it first. Frees no
    /// table; does nothing to a page not mapped.
    ///
    /// # Safety
    /// As [`Edit::piece`]'s, for the page `va`.
    #[inline]
    pub unsafe fn unmap_page(space: &'a S, frames: &'a F, va: u64)
    {
        let mut edit = Self::begin(space, frames, va, 1);
        let tables = edit.lock();
        let prior = tables.unmap(va);
        space.flush_page(va);
        let changed = prior.map_or(Owed::Nothing, |_| Owed::LeavesElsewhere);
        edit.release(tables, changed, Owed::LeavesElsewhere);
        if let Some(prior) = prior
        {
            edit.release_later(prior);
        }
        edit.finish();
    }
}

impl<'a, S: Edited, F: TableFrames> Edit<'a, S, F>
{
    /// Start the edit of the `pages` pages from `base`.
    ///
    /// # Safety
    /// `base` is page-aligned and the span lies in the user half. `frames` is the
    /// source of the space's pooled tables, or, for an edit that only maps pages,
    /// of the tables it adds. The caller holds no lock.
    #[inline]
    pub unsafe fn piece(space: &'a S, frames: &'a F, base: u64, pages: usize) -> Self
    {
        Self::begin(space, frames, base, pages)
    }
}

impl<'a, S: Edited, F: TableFrames, B: Batch> Edit<'a, S, F, B>
{
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn begin(space: &'a S, frames: &'a F, base: u64, pages: usize) -> Self
    {
        space.enter();
        Self {
            debt: Debt {
                space,
                base,
                pages,
                owed: Owed::Nothing,
                recorded: None,
            },
            frames,
            replaced: None,
        }
    }

    /// Take the space's lock.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn lock(&self) -> Locked<'a, S, F>
    {
        let space = self.debt.space;
        space.lock();
        Locked {
            space,
            tables: UserTables {
                root: space.root(),
                frames: self.frames,
            },
        }
    }

    /// Release the lock before the invalidation the edit owes, which needs none
    /// of it: `changed`, for what this hold of the lock changed and has not
    /// invalidated. The space records the edit's span until the invalidation is
    /// made.
    ///
    /// When it changed nothing another CPU has to drop, it owes `found` while the
    /// invalidation of an edit on another CPU whose span meets its own is still to
    /// come: the entries it found can be that edit's, and no CPU may use what they
    /// replaced once this one returns. It records nothing for that. The span of the
    /// edit that made the change stays until no CPU uses what it replaced, and
    /// edits that changed nothing, if recorded, would make each other owe without
    /// end.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn release(&mut self, locked: Locked<'a, S, F>, changed: Owed, found: Owed)
    {
        let space = self.debt.space;
        // Tested before the rest, since most pages a piece maps were unmapped.
        if changed != Owed::Nothing
        {
            self.debt.owe(changed);
        }
        if changed > Owed::LeavesHere
        {
            debug_assert!(found <= changed, "its own debt covers what it found");
            if self.debt.recorded.is_none()
            {
                let (base, pages) = (self.debt.base, self.debt.pages);
                self.debt.recorded = Some(space.in_flight().record(base, pages));
            }
        }
        // The span is read after the test, so that a map beside no unmap never
        // loads it.
        else if !space.in_flight().is_empty()
            && space.in_flight().meets(self.debt.base, self.debt.pages)
        {
            self.debt.owe(found);
        }
        drop(locked);
    }

    /// What the rewrite of the leaf of `va` owes, and what the edit owes for the
    /// change of another that it may have found there: `changed` and `found` of
    /// [`release`](Self::release). Called under the lock, after the store.
    ///
    /// A piece flushes nothing here, so what it found is owed on every CPU. A
    /// one-page edit drops this CPU's translation at once, for one instruction,
    /// and owes the other CPUs alone; but where no CPU caches a not-present entry
    /// a page not mapped before needs no flush, and what the edit found there is
    /// owed on this CPU too.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn rewritten(&self, va: u64, outcome: MapOutcome) -> (Owed, Owed)
    {
        if !B::ONE_PAGE
        {
            let changed = match outcome
            {
                MapOutcome::Fresh => Owed::Nothing,
                MapOutcome::Widen => Owed::LeavesHere,
                MapOutcome::Replace => Owed::Leaves,
            };
            return (changed, Owed::Leaves);
        }
        if outcome == MapOutcome::Fresh && !CACHES_NOT_PRESENT_ENTRIES
        {
            return (Owed::Nothing, Owed::Leaves);
        }
        self.debt.space.flush_page(va);
        let changed = if outcome.needs_remote_shootdown()
        {
            Owed::LeavesElsewhere
        }
        else
        {
            Owed::Nothing
        };
        (changed, Owed::LeavesElsewhere)
    }

    /// Whether the `bytes` bytes from `va` lie in the edit's span, which its
    /// invalidation covers.
    fn covers(&self, va: u64, bytes: u64) -> bool
    {
        let span = super::span_of(self.debt.base, self.debt.pages);
        span.start <= va && va.saturating_add(bytes) <= span.end
    }

    /// Settle the edit: the invalidation, preemption on again, the counts.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn end(&mut self)
    {
        let flushed = self.debt.settle();
        let space = self.debt.space;
        space.leave();
        if let Some(batch) = &mut self.replaced
        {
            batch.release(flushed, |phys| space.lower(phys));
        }
    }

    /// End the edit here. `Drop` would do the same through a call of the drop
    /// glue, for which the edit has to lie in memory; ended here, it stays in
    /// registers.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn finish(self)
    {
        ManuallyDrop::new(self).end();
    }

    /// Release the frame `phys` of a replaced leaf once the edit is settled.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    fn release_later(&mut self, phys: u64)
    {
        let batch = self.replaced.get_or_insert_with(B::new);
        self.debt.release_later(batch, phys);
    }

    /// Map the page `va` to the frame `phys` with `flags`, recording `grant`, the
    /// Write and Execute rights of the capability the map names, in the leaf.
    ///
    /// The frame's count rises before the leaf is written, and a replaced
    /// frame's falls after the invalidation. A page not mapped before, or one
    /// whose rights only widen, owes no other CPU anything
    /// ([`MapOutcome`]) but what
    /// [`release`](Self::release) says.
    ///
    /// # Errors
    /// `Err(())`, with the page as it was, when `va` lies outside the user range
    /// ([`in_user_range`](crate::mm::in_user_range)), when the frame's count is
    /// saturated, or when no frame is left for a table.
    ///
    /// # Safety
    /// `va` lies in the edit's span, and `phys` is a 4 KiB-aligned frame the
    /// caller may map.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    pub unsafe fn map(
        &mut self,
        va: u64,
        phys: u64,
        flags: PageFlags,
        grant: LeafGrant,
    ) -> Result<(), ()>
    {
        debug_assert!(self.covers(va, PAGE));
        // No user leaf is ever installed outside the user range: below
        // `USER_VA_FLOOR`, a kernel load through a null pointer would read it.
        if !crate::mm::in_user_range(va)
        {
            return Err(());
        }
        let space = self.debt.space;
        space.raise(phys)?;
        let tables = self.lock();
        let Ok((outcome, prior)) = tables.map(va, phys, flags, grant)
        else
        {
            drop(tables);
            space.lower(phys);
            return Err(());
        };
        let (changed, found) = self.rewritten(va, outcome);
        self.release(tables, changed, found);
        if let Some(prior) = prior
        {
            self.release_later(prior);
        }
        Ok(())
    }

    /// Map the pages of [`GROUP_BYTES`] from `va` to the contiguous frames from
    /// `phys` as one contiguity group, a RISC-V Svnapot 64 KiB group
    /// (core/kernel/docs/memory-internals.md § NAPOT Contiguity (RISC-V)):
    /// `true` when every page is mapped. `false`, with nothing mapped, when the
    /// architecture has no group (x86-64), `va` or `phys` is not aligned to one,
    /// a page of the group lies outside the user range or is mapped already, a
    /// frame's count is saturated, or no frame is left for a table; the caller
    /// then maps the pages one by one with [`map`](Self::map). `flags` holds for
    /// every frame, and each leaf records `grant`.
    ///
    /// The pages were unmapped, so no CPU is owed anything but what
    /// [`release`](Self::release) says.
    ///
    /// # Safety
    /// As [`map`](Self::map)'s, for every page of the group.
    pub unsafe fn map_group(
        &mut self,
        va: u64,
        phys: u64,
        flags: PageFlags,
        grant: LeafGrant,
    ) -> bool
    {
        const LAST_PAGE: u64 = GROUP_BYTES.wrapping_sub(PAGE);
        if LAST_PAGE == 0
            || !(va | phys).is_multiple_of(GROUP_BYTES)
            || !crate::mm::in_user_range(va)
            || !va
                .checked_add(LAST_PAGE)
                .is_some_and(crate::mm::in_user_range)
        {
            return false;
        }
        debug_assert!(self.covers(va, GROUP_BYTES));
        let space = self.debt.space;
        // The frames lie in one Memory object, so no sum below wraps.
        let mut raised = 0;
        for offset in (0..GROUP_BYTES).step_by(PAGE_SIZE)
        {
            if space.raise(phys.wrapping_add(offset)).is_err()
            {
                break;
            }
            raised = offset.wrapping_add(PAGE);
        }
        if raised == GROUP_BYTES
        {
            let tables = self.lock();
            if tables.map_group(va, phys, flags, grant)
            {
                self.release(tables, Owed::Nothing, Owed::Leaves);
                return true;
            }
        }
        for offset in (0..raised).step_by(PAGE_SIZE)
        {
            space.lower(phys.wrapping_add(offset));
        }
        false
    }

    /// Give the page `va` the rights of `flags`, checked against the leaf's
    /// [`LeafGrant`], the caller being responsible for W^X and the rights of the
    /// capability the call names. A narrowed page owes the other CPUs its
    /// invalidation; a widened one owes them nothing but what
    /// [`release`](Self::release) says.
    ///
    /// A page of a large leaf whose rights `flags` leaves as they are changes
    /// nothing; any other protect of one demotes the large leaf first, in the
    /// frame kept for it (core/kernel/docs/memory-internals.md § Large Leaves).
    /// `Ok(true)` when the page's 2 MiB window may now be one translation and is
    /// worth a [`promote`](Self::promote), `Ok(false)` when the walk rules that
    /// out.
    ///
    /// # Errors
    /// [`PagingError::NotMapped`] when nothing maps `va`, and
    /// [`PagingError::NotGranted`], changing nothing, when `flags` asks for write
    /// or execute beyond the leaf's grant; [`PagingError::OutOfFrames`] when a
    /// large leaf cannot be demoted.
    ///
    /// # Safety
    /// `va` lies in the edit's span.
    #[expect(
        clippy::inline_always,
        reason = "a one-page edit is straight code only when its state never reaches memory, which one call out of line forces"
    )]
    #[inline(always)]
    pub unsafe fn protect(&mut self, va: u64, flags: PageFlags) -> Result<bool, PagingError>
    {
        debug_assert!(self.covers(va, PAGE));
        let tables = self.lock();
        let (outcome, may_promote) = tables.protect(va, flags)?;
        let (changed, found) = self.rewritten(va, outcome);
        self.release(tables, changed, found);
        Ok(may_promote)
    }

    /// Unmap every page of the span, passing over an absent table whole, and,
    /// with [`EmptyTables::Reclaim`], free each table the clear left empty to the
    /// pool that funded it. Returns the table frames freed.
    ///
    /// When it freed a table, the invalidation is made here, under the lock: a
    /// freed table frame is handed out again only under this lock, so no CPU
    /// reuses one before every CPU has dropped the entry that named it. A CPU
    /// that waits for the lock still answers the shootdown ([`Edited::lock`]
    /// waits with interrupts enabled), so the two cannot deadlock. Otherwise the
    /// lock goes before the last invalidation, and only those of a full release
    /// batch are made under it.
    pub fn unmap_span(mut self, tables: EmptyTables) -> usize
    {
        let locked = self.lock();
        let (base, pages) = (self.debt.base, self.debt.pages);
        let debt = &mut self.debt;
        let batch = self.replaced.get_or_insert_with(B::new);
        let freed = locked.unmap_span(base, pages, tables, &mut |phys| {
            debt.owe(Owed::Leaves);
            // A drain covers the leaves cleared so far; a table freed so far
            // waits under the lock for the invalidation below.
            debt.release_later(batch, phys);
        });
        if freed != 0
        {
            debt.owe(Owed::Tables);
            let _ = debt.settle();
            drop(locked);
        }
        else
        {
            let changed = debt.owed;
            self.release(locked, changed, Owed::Leaves);
        }
        self.finish();
        freed
    }

    /// Unmap each page of the span that still maps the matching page of the
    /// physical span from `phys`, and leave every other page as it is. Returns the
    /// number unmapped. Frees no table.
    ///
    /// No CPU uses a frame of the physical span through this one once this
    /// returns, also where another CPU has cleared or remapped the page and not
    /// yet invalidated it ([`release`](Self::release)).
    pub fn unmap_if_phys(mut self, phys: u64) -> usize
    {
        let tables = self.lock();
        let base = self.debt.base;
        let mut unmapped = 0usize;
        for va in super::span_of(base, self.debt.pages).step_by(PAGE_SIZE)
        {
            let frame = phys.wrapping_add(va.wrapping_sub(base));
            if tables
                .translate(va)
                .is_some_and(|(mapped, _)| mapped == frame)
            {
                tables.unmap(va);
                self.debt.owe(Owed::Leaves);
                // A drain settles under the lock, for the leaves cleared so far.
                self.release_later(frame);
                // At most the span's pages, so the count never saturates.
                unmapped = unmapped.saturating_add(1);
            }
        }
        self.release(tables, self.debt.owed, Owed::Leaves);
        self.finish();
        unmapped
    }

    /// Whether a page of the span maps the matching page of the physical span
    /// from `phys`, which [`unmap_if_phys`](Self::unmap_if_phys) would unmap.
    /// Changes no entry.
    ///
    /// When none does, no CPU uses such a page through the span once this returns,
    /// as after `unmap_if_phys`: the caller takes the answer for the end of the
    /// mapping, and makes no other withdrawal of it.
    pub fn maps_if_phys(mut self, phys: u64) -> bool
    {
        let tables = self.lock();
        let base = self.debt.base;
        let mapped = super::span_of(base, self.debt.pages)
            .step_by(PAGE_SIZE)
            .any(|va| {
                let frame = phys.wrapping_add(va.wrapping_sub(base));
                tables.translate(va).is_some_and(|(at, _)| at == frame)
            });
        if mapped
        {
            drop(tables);
        }
        else
        {
            self.release(tables, Owed::Nothing, Owed::Leaves);
        }
        self.finish();
        mapped
    }

    /// Make each 2 MiB window the span meets one large leaf when its 512 leaves
    /// are one translation a large leaf can hold and its leaf table came from the
    /// pool (core/kernel/docs/memory-internals.md § Large Leaves); returns the
    /// number of windows promoted. The span meets at most [`PROMOTE_BATCH`]
    /// windows.
    ///
    /// All of it runs under one hold of the lock: the replaced tables are read
    /// again and kept only once no CPU can walk them.
    pub fn promote(mut self) -> usize
    {
        let tables = self.lock();
        let span = super::span_of(self.debt.base, self.debt.pages);
        let mut window = span.start & !(LARGE_PAGE_SIZE - 1);
        debug_assert!(
            span.end <= window.saturating_add(LARGE_PAGE_SIZE.saturating_mul(PROMOTE_BATCH as u64))
        );
        let mut replaced = [(0u64, 0u64); PROMOTE_BATCH];
        let mut count = 0usize;
        for slot in &mut replaced
        {
            if window >= span.end
            {
                break;
            }
            if let Some(table) = tables.promote(window)
            {
                *slot = (window, table);
                // At most PROMOTE_BATCH.
                count = count.saturating_add(1);
            }
            // The span lies in the user half, so the next window does not wrap.
            window = window.wrapping_add(LARGE_PAGE_SIZE);
        }
        if count != 0
        {
            self.debt.owe(Owed::Space);
            let flushed = self.debt.settle();
            for &(window, table) in replaced.iter().filter(|&&(_, table)| table != 0)
            {
                // SAFETY: table is what `promote` returned for the window under
                // this hold of the lock.
                unsafe { tables.finish_promotion(window, table, &flushed) };
            }
        }
        drop(tables);
        self.finish();
        count
    }

    /// Clear the accessed bit of each page of the span that is mapped and that
    /// `reported` names, as [`UserTables::clear_accessed`] does. Owes nothing,
    /// unless [`WarmLargeLeaf::Split`] demoted a large leaf: every CPU then drops
    /// the space's translations, so that the next harvest reads each page's own
    /// bit.
    pub fn clear_accessed(mut self, reported: &impl Fn(u64) -> bool, warm: WarmLargeLeaf)
    {
        let (base, pages) = (self.debt.base, self.debt.pages);
        let tables = self.lock();
        let split = tables.clear_accessed(base, pages, reported, warm);
        drop(tables);
        if split
        {
            self.debt.owe(Owed::Space);
        }
        self.finish();
    }
}

impl<S: Edited, F: TableFrames, B: Batch> Drop for Edit<'_, S, F, B>
{
    fn drop(&mut self)
    {
        self.end();
    }
}

#[cfg(test)]
mod tests
{
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};
    use std::ops::Range;

    use super::super::tree::{
        ALL, Arena, DEVICE, FRAMES, LEVELS, RO, RW, RX, Random, Space, WINDOW, middle,
    };
    use super::super::{Entries, EntryFormat};
    use super::*;
    use crate::arch::current::paging::user_leaf_flags;

    /// What one CPU caches of a space: every word a leaf of a page has held
    /// since the page was last invalidated, and every table an entry has named
    /// since the cached entries were.
    #[derive(Default)]
    struct Cached
    {
        leaves: BTreeMap<u64, BTreeSet<u64>>,
        tables: BTreeSet<u64>,
    }

    impl Cached
    {
        /// Drop no more than the architecture promises for `flush`.
        fn drop_named(&mut self, flush: Flush)
        {
            match flush
            {
                Flush::Leaf(va) =>
                {
                    self.leaves.remove(&va);
                }
                Flush::Pages { base, pages } =>
                {
                    let end = base + pages as u64 * PAGE;
                    self.leaves.retain(|va, _| !(base..end).contains(va));
                    if VA_INVAL_DROPS_TABLE_CACHES
                    {
                        self.tables.clear();
                    }
                }
                Flush::Space => *self = Self::default(),
            }
        }
    }

    /// A space that runs on two CPUs, this one and another, which cache every
    /// entry of its tables at each step of an edit. Each step fails when one of
    /// them caches a leaf whose frame no longer counts it, or a table whose frame
    /// may be in use again.
    struct Watched
    {
        tree: Space,
        /// The first of the four windows the test edits, whose middle a table
        /// of every level ends at.
        base: u64,
        counts: RefCell<BTreeMap<u64, usize>>,
        here: RefCell<Cached>,
        elsewhere: RefCell<Cached>,
        locked: Cell<bool>,
        entered: Cell<bool>,
        in_flight: SpansInFlight,
        /// The most edits in that record when an invalidation started.
        most_in_flight: Cell<u64>,
        /// The edit a third CPU makes at the next such moment, and the pages from
        /// `base` it covers.
        meanwhile: Cell<Option<(Moment, Range<u64>, PageEdit)>>,
        /// The invalidations made.
        rounds: RefCell<Vec<(Flush, Cpus)>>,
        /// The pages flushed on this CPU as they were written.
        flushed: RefCell<Vec<u64>>,
        /// The flushes of this CPU alone at a settling.
        here_alone: RefCell<Vec<Flush>>,
    }

    /// When a third CPU's edit comes in.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Moment
    {
        /// Once the edit has released the lock.
        Unlocked,
        /// Once its invalidation has started, with the lock released and before
        /// any CPU has answered.
        Invalidating,
    }

    const PAGES: usize = 4 * 512;

    impl Watched
    {
        fn new(level: usize) -> Self
        {
            // The five-level tree is edited under its first root entry, where
            // the host's user range ends.
            Self {
                tree: Space::new(level),
                base: middle(level.min(3)) - 2 * WINDOW,
                counts: RefCell::default(),
                here: RefCell::default(),
                elsewhere: RefCell::default(),
                locked: Cell::new(false),
                entered: Cell::new(false),
                in_flight: SpansInFlight::new(),
                most_in_flight: Cell::new(0),
                meanwhile: Cell::new(None),
                rounds: RefCell::default(),
                flushed: RefCell::default(),
                here_alone: RefCell::default(),
            }
        }

        /// Pass each mapped page and its leaf to `on_leaf`.
        fn live(&self, mut on_leaf: impl FnMut(u64, u64, u64))
        {
            let end = self.base + PAGES as u64 * PAGE;
            let stop =
                self.tree
                    .tables()
                    .scan(self.base, end, usize::MAX, &mut |va, phys, word| {
                        on_leaf(va, phys, word);
                        true
                    });
            assert_eq!(stop, end);
        }

        /// Both CPUs cache every entry of the tree as it is now.
        fn walk(&self)
        {
            let (tables, _) = self.tree.named();
            for cached in [&self.here, &self.elsewhere]
            {
                let mut cached = cached.borrow_mut();
                cached.tables.extend(&tables);
                self.live(|va, _, word| {
                    cached.leaves.entry(va).or_default().insert(word);
                });
            }
        }

        /// Fail when a CPU caches a use of a frame the edit has let go.
        fn check(&self)
        {
            let mut users: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
            let kept = self.tree.arena.kept.borrow();
            let live = self.tree.arena.live.borrow();
            for cached in [&self.here, &self.elsewhere]
            {
                let cached = cached.borrow();
                for (&va, words) in &cached.leaves
                {
                    for &word in words
                    {
                        users
                            .entry(Entries::frame(word, va))
                            .or_default()
                            .insert(va);
                    }
                }
                for table in &cached.tables
                {
                    assert!(!kept.contains(table), "a kept table a CPU still walks");
                    assert!(
                        self.locked.get() || live.contains_key(table),
                        "a freed table a CPU still walks, with the lock released"
                    );
                }
            }
            let counts = self.counts.borrow();
            for (phys, pages) in users
            {
                assert!(
                    counts.get(&phys).is_some_and(|&count| count >= pages.len()),
                    "the frame {phys:#x} released while a CPU caches a leaf that maps it"
                );
            }
        }

        fn step(&self)
        {
            self.walk();
            self.check();
        }

        /// The space at rest, after an edit: nothing is held, each frame counts
        /// its leaves, and no CPU caches a right or a frame its page has lost.
        fn at_rest(&self)
        {
            assert!(!self.locked.get() && !self.entered.get());
            assert_eq!(self.in_flight.edits(), 0);
            self.check();
            self.tree.audit();
            let mut mapped: BTreeMap<u64, usize> = BTreeMap::new();
            self.live(|_, phys, _| *mapped.entry(phys).or_default() += 1);
            assert_eq!(
                *self.counts.borrow(),
                mapped,
                "a count that is not its leaves"
            );
            self.current(&(0..PAGES as u64));
        }

        /// Fail when a CPU caches a right or a frame a page of `pages`, counted from
        /// `base`, has lost.
        fn current(&self, pages: &Range<u64>)
        {
            let pages = self.base + pages.start * PAGE..self.base + pages.end * PAGE;
            let mut leaves = BTreeMap::new();
            self.live(|va, phys, word| {
                leaves.insert(va, (phys, user_leaf_flags(word).expect("a user leaf")));
            });
            for (cached, here) in [(&self.here, true), (&self.elsewhere, false)]
            {
                for (&va, words) in cached.borrow().leaves.range(pages.clone())
                {
                    for &word in words
                    {
                        let flags = user_leaf_flags(word).expect("a user leaf");
                        let &(phys, now) = leaves.get(&va).expect("a cached page not mapped");
                        assert_eq!(phys, Entries::frame(word, va), "{va:#x}: a stale frame");
                        assert!(
                            flags == now
                                || !here
                                    && now.writable >= flags.writable
                                    && now.executable >= flags.executable,
                            "{va:#x}: a stale right"
                        );
                    }
                }
            }
        }

        /// The edit of `count` pages from `va`.
        fn piece(&self, va: u64, count: usize) -> Edit<'_, Self, Arena>
        {
            // SAFETY: the arena is the source of the tree's tables, and one
            // edit runs at a time.
            unsafe { Edit::piece(self, &self.tree.arena, va, count) }
        }

        /// Map `count` pages from `va` to the frames from `phys` in one piece, as
        /// `SYS_MEM_MAP` does.
        fn map(&self, va: u64, count: usize, phys: u64, flags: PageFlags)
        {
            let mut piece = self.piece(va, count);
            let mut offset = 0;
            while offset < count as u64 * PAGE
            {
                let group = offset + GROUP_BYTES <= count as u64 * PAGE
                    // SAFETY: the group lies in the piece; no frame is real.
                    && unsafe { piece.map_group(va + offset, phys + offset, flags, ALL) };
                if !group
                {
                    // SAFETY: as above, for the page.
                    unsafe { piece.map(va + offset, phys + offset, flags, ALL) }.expect("a map");
                }
                offset += if group { GROUP_BYTES } else { PAGE };
            }
        }

        /// Make the third CPU's edit when `now` is its moment.
        fn third_cpu(&self, now: Moment)
        {
            match self.meanwhile.take()
            {
                Some((moment, pages, edit)) if moment == now =>
                {
                    self.entered.set(false);
                    edit(self);
                    self.current(&pages);
                    self.entered.set(true);
                }
                later => self.meanwhile.set(later),
            }
        }

        /// The invalidations made since the last call.
        fn rounds(&self) -> Vec<(Flush, Cpus)>
        {
            self.rounds.take()
        }
    }

    // SAFETY: the tree's one thread, whose CPUs are the two `Cached`.
    unsafe impl Edited for Watched
    {
        fn enter(&self)
        {
            assert!(!self.entered.replace(true), "an edit within an edit");
            self.step();
        }

        fn leave(&self)
        {
            assert!(!self.locked.get());
            self.step();
            assert!(self.entered.replace(false));
        }

        fn lock(&self)
        {
            assert!(self.entered.get() && !self.locked.replace(true));
        }

        fn unlock(&self)
        {
            assert!(self.locked.replace(false));
            self.step();
            self.third_cpu(Moment::Unlocked);
        }

        fn in_flight(&self) -> &SpansInFlight
        {
            &self.in_flight
        }

        fn root(&self) -> Root<'_>
        {
            self.tree.root()
        }

        fn raise(&self, phys: u64) -> Result<(), ()>
        {
            *self.counts.borrow_mut().entry(phys).or_default() += 1;
            Ok(())
        }

        fn lower(&self, phys: u64)
        {
            let mut counts = self.counts.borrow_mut();
            let count = counts.get_mut(&phys).expect("a counted frame");
            *count -= 1;
            if *count == 0
            {
                counts.remove(&phys);
            }
            drop(counts);
            self.check();
        }

        fn flush_page(&self, va: u64)
        {
            assert!(self.entered.get());
            self.here.borrow_mut().leaves.remove(&va);
            self.flushed.borrow_mut().push(va);
        }

        fn flush_here(&self, flush: Flush)
        {
            assert!(self.entered.get());
            self.step();
            self.here.borrow_mut().drop_named(flush);
            self.here_alone.borrow_mut().push(flush);
        }

        fn invalidate(&self, flush: Flush, cpus: Cpus)
        {
            assert!(self.entered.get());
            self.step();
            let most = self.most_in_flight.get().max(self.in_flight.edits());
            self.most_in_flight.set(most);
            if !self.locked.get()
            {
                self.third_cpu(Moment::Invalidating);
            }
            self.elsewhere.borrow_mut().drop_named(flush);
            if cpus == Cpus::All
            {
                self.here.borrow_mut().drop_named(flush);
            }
            self.rounds.borrow_mut().push((flush, cpus));
        }
    }

    // Defect caught: a frame's count lowered, a freed table handed out or a
    // replaced table kept before the CPUs drop their use of it; an edit that ends
    // without the invalidation it owes, or with one that covers too little.
    #[test]
    fn no_edit_lets_go_of_what_a_cpu_still_caches()
    {
        for level in LEVELS
        {
            let space = Watched::new(level);
            let mut random = Random(0x9E37_79B9_7F4A_7C15 ^ level as u64);
            for _ in 0..160
            {
                let count = [1, 1, 5, 33, 40][random.below(5)];
                let va = space.base + random.below(PAGES - count) as u64 * PAGE;
                let window = va & !(WINDOW - 1);
                let flags = [RW, RW, RO, RX, DEVICE][random.below(5)];
                let phys = FRAMES + (va - space.base) + random.below(4) as u64 / 3 * PAGE;
                match random.below(10)
                {
                    0 | 1 => space.map(va, count, phys, flags),
                    2 =>
                    {
                        // SAFETY: the page is the edit's; no frame is real.
                        let mapped = unsafe {
                            Edit::map_page(&space, &space.tree.arena, va, phys, flags, ALL)
                        };
                        mapped.expect("a map");
                    }
                    3 =>
                    {
                        // SAFETY: the page is the edit's.
                        let _ = unsafe { Edit::protect_page(&space, &space.tree.arena, va, flags) };
                    }
                    4 =>
                    {
                        let mut piece = space.piece(va, count);
                        for page in super::super::span_of(va, count).step_by(PAGE_SIZE)
                        {
                            // SAFETY: the page lies in the piece.
                            let _ = unsafe { piece.protect(page, flags) };
                        }
                    }
                    5 =>
                    {
                        // SAFETY: the page is the edit's.
                        unsafe { Edit::unmap_page(&space, &space.tree.arena, va) };
                    }
                    6 =>
                    {
                        space.piece(va, count).unmap_span(EmptyTables::Reclaim);
                    }
                    7 =>
                    {
                        let whole = [EmptyTables::Keep, EmptyTables::Reclaim][random.below(2)];
                        space.piece(window, 512).unmap_span(whole);
                    }
                    8 =>
                    {
                        space.piece(va, count).unmap_if_phys(phys);
                    }
                    _ =>
                    {
                        space.map(window, 512, FRAMES + (window - space.base), RW);
                        space.piece(window, 512).promote();
                        space
                            .piece(va, count)
                            .clear_accessed(&|_| true, WarmLargeLeaf::Split);
                    }
                }
                space.at_rest();
            }
            space
                .piece(space.base, PAGES)
                .unmap_span(EmptyTables::Reclaim);
            space.at_rest();
            assert!(space.counts.borrow().is_empty());
            assert!(space.tree.arena.live.borrow().is_empty());
        }
    }

    // Defect caught: a full batch drained before the invalidation that covers
    // the leaves it holds, or one that loses the frame that did not fit.
    #[test]
    fn a_full_release_batch_is_drained_behind_an_invalidation()
    {
        let space = Watched::new(LEVELS[0]);
        // The batch overflows twice, and the last leaf owes one round more.
        let pages = 2 * RELEASE_RUNS + 2;
        let vas = || super::super::span_of(space.base, pages).step_by(PAGE_SIZE);
        // No two frames are contiguous, so each is a run of its own.
        let apart = |va: u64| FRAMES + 2 * (va - space.base);
        for va in vas()
        {
            space.map(va, 1, apart(va), RW);
        }
        assert_eq!(space.rounds(), [], "a fresh map owes no invalidation");
        let mut piece = space.piece(space.base, pages);
        for va in vas()
        {
            // SAFETY: the page lies in the piece; no frame is real.
            unsafe { piece.map(va, apart(va) + PAGE, RW, ALL) }.expect("a map");
        }
        drop(piece);
        space.at_rest();
        assert_eq!(space.rounds(), [(Flush::Space, Cpus::All); 3]);

        space.piece(space.base, pages).unmap_span(EmptyTables::Keep);
        space.at_rest();
        assert_eq!(space.rounds(), [(Flush::Space, Cpus::All); 3]);
        assert!(space.counts.borrow().is_empty());
    }

    /// How an edit rewrites each page of a span that starts at the tree's base.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum By
    {
        Map,
        Protect,
    }

    // Defects caught: a narrowed or replaced page that leaves a CPU its old
    // translation when the call returns; a piece that flushes this CPU page by
    // page, interrupts other CPUs for pages that were unmapped or only gain
    // rights, or leaves this CPU the narrower rights of a widened page; and a
    // one-page map that flushes a page no CPU can cache.
    #[test]
    fn a_rewrite_owes_each_cpu_what_it_can_still_cache()
    {
        const OTHER: u64 = FRAMES + 4096 * PAGE;
        let rewrites = [
            (None, RW, FRAMES, MapOutcome::Fresh, &[By::Map][..]),
            (
                Some(RO),
                RW,
                FRAMES,
                MapOutcome::Widen,
                &[By::Map, By::Protect],
            ),
            (
                Some(RW),
                RO,
                FRAMES,
                MapOutcome::Replace,
                &[By::Map, By::Protect],
            ),
            (Some(RW), RW, OTHER, MapOutcome::Replace, &[By::Map]),
            (Some(RW), RO, OTHER, MapOutcome::Replace, &[By::Map]),
        ];
        for (prior, flags, phys, outcome, ways) in rewrites
        {
            // None for the one-page edit, else a piece of that many pages.
            for (&by, piece) in ways
                .iter()
                .flat_map(|by| [None, Some(1), Some(2), Some(33)].map(|piece| (by, piece)))
            {
                let space = Watched::new(LEVELS[0]);
                let (base, arena) = (space.base, &space.tree.arena);
                if let Some(prior) = prior
                {
                    space.map(base, piece.unwrap_or(1), FRAMES, prior);
                }
                let named = match piece
                {
                    None | Some(1) => Flush::Leaf(base),
                    Some(33) => Flush::Space,
                    Some(pages) => Flush::Pages { base, pages },
                };
                match (by, piece)
                {
                    (By::Map, None) =>
                    {
                        // SAFETY: the page is the edit's; no frame is real.
                        unsafe { Edit::map_page(&space, arena, base, phys, flags, ALL) }
                            .expect("a map");
                    }
                    (By::Protect, None) =>
                    {
                        // SAFETY: the page is the edit's.
                        unsafe { Edit::protect_page(&space, arena, base, flags) }
                            .expect("a protect");
                    }
                    (By::Map, Some(pages)) => space.map(base, pages, phys, flags),
                    (By::Protect, Some(pages)) =>
                    {
                        let mut edit = space.piece(base, pages);
                        for va in super::super::span_of(base, pages).step_by(PAGE_SIZE)
                        {
                            // SAFETY: the page lies in the piece.
                            unsafe { edit.protect(va, flags) }.expect("a protect");
                        }
                    }
                }
                space.at_rest();

                let case = format!("{by:?} {prior:?} to {flags:?}, piece {piece:?}");
                let replaced = outcome == MapOutcome::Replace;
                let (flushed, here_alone, cpus) = if piece.is_none()
                {
                    let flushes = outcome != MapOutcome::Fresh || CACHES_NOT_PRESENT_ENTRIES;
                    (flushes.then_some(base), None, Cpus::Others)
                }
                else
                {
                    let widened = outcome == MapOutcome::Widen;
                    (None, widened.then_some(named), Cpus::All)
                };
                assert_eq!(space.flushed.take(), Vec::from_iter(flushed), "{case}");
                assert_eq!(
                    space.here_alone.take(),
                    Vec::from_iter(here_alone),
                    "{case}"
                );
                let rounds = replaced.then_some((named, cpus));
                assert_eq!(space.rounds(), Vec::from_iter(rounds), "{case}");
            }
        }
    }

    type PageEdit = fn(&Watched);

    /// The edits that take a frame or a right from the first page, which maps
    /// `FRAMES` with `RW`, and release the lock before they invalidate it.
    const TAKING: [(&str, PageEdit); 5] = [
        ("unmap_page", unmap_first),
        ("map", remap_first),
        ("protect", protect_first),
        ("unmap_span", |space| {
            space.piece(space.base, 1).unmap_span(EmptyTables::Keep);
        }),
        ("unmap_if_phys", |space| {
            space.piece(space.base, 1).unmap_if_phys(FRAMES);
        }),
    ];

    fn unmap_first(space: &Watched)
    {
        // SAFETY: the page is the edit's; no frame is real.
        unsafe { Edit::unmap_page(space, &space.tree.arena, space.base) };
    }

    fn remap_first(space: &Watched)
    {
        space.map(space.base, 1, FRAMES + PAGE, RO);
    }

    fn map_first_page(space: &Watched)
    {
        let phys = FRAMES + PAGE;
        // SAFETY: the page is the edit's; no frame is real.
        let mapped = unsafe { Edit::map_page(space, &space.tree.arena, space.base, phys, RO, ALL) };
        mapped.expect("a map");
    }

    /// The CPUs a one-page map owes for an unmap it found: this one too where it
    /// flushes no page that was not mapped.
    const FOUND_EMPTY: Cpus = if CACHES_NOT_PRESENT_ENTRIES
    {
        Cpus::Others
    }
    else
    {
        Cpus::All
    };

    fn protect_first(space: &Watched)
    {
        // SAFETY: the page is the edit's; no frame is real.
        let protected = unsafe { Edit::protect_page(space, &space.tree.arena, space.base, RO) };
        protected.expect("a protect");
    }

    /// Edits that find the first page as one of `TAKING` left it, with that one's
    /// name, and change nothing another CPU has to drop; and the CPUs whose
    /// invalidation each owes while that one's is still to come.
    const FINDING: [(&str, &str, Cpus, PageEdit); 15] = [
        ("map", "unmap_page", Cpus::All, remap_first),
        ("map", "unmap_span", Cpus::All, remap_first),
        ("map", "map", Cpus::All, remap_first),
        ("map_page", "unmap_page", FOUND_EMPTY, map_first_page),
        ("map_page", "unmap_span", FOUND_EMPTY, map_first_page),
        ("map_page", "map", Cpus::Others, map_first_page),
        ("map_group", "unmap_page", Cpus::All, |space| {
            let mut piece = space.piece(space.base, 16);
            // SAFETY: the group lies in the piece; no frame is real.
            let group = unsafe { piece.map_group(space.base, FRAMES + 16 * PAGE, RW, ALL) };
            assert_eq!(group, GROUP_BYTES != PAGE);
        }),
        ("protect", "protect", Cpus::Others, protect_first),
        ("protect", "map", Cpus::Others, protect_first),
        ("protect in a piece", "protect", Cpus::All, |space| {
            // SAFETY: the page is the edit's.
            let protected = unsafe { space.piece(space.base, 1).protect(space.base, RO) };
            protected.expect("a protect");
        }),
        ("protect in a piece", "map", Cpus::All, |space| {
            // SAFETY: the page is the edit's.
            let protected = unsafe { space.piece(space.base, 1).protect(space.base, RO) };
            protected.expect("a protect");
        }),
        ("unmap_page", "unmap_if_phys", Cpus::Others, unmap_first),
        ("unmap_span", "unmap_page", Cpus::All, |space| {
            space.piece(space.base, 1).unmap_span(EmptyTables::Keep);
        }),
        ("unmap_if_phys", "map", Cpus::All, |space| {
            assert_eq!(space.piece(space.base, 1).unmap_if_phys(FRAMES), 0);
        }),
        ("maps_if_phys", "map", Cpus::All, |space| {
            assert!(!space.piece(space.base, 1).maps_if_phys(FRAMES));
        }),
    ];

    // Defect caught: an edit that finds a page as another CPU's edit has just made
    // it, owes nothing for it, and returns before that CPU has invalidated it, so
    // that a third CPU goes on using what the page mapped before. And one that owes
    // an invalidation, an interrupt on every CPU of the space, when none is to come;
    // or that records its own span for it, so that edits which overlap and change
    // nothing make each other owe without end.
    #[test]
    fn an_edit_that_changes_nothing_owes_what_another_has_still_to_invalidate()
    {
        for (finding, taking, cpus, find) in FINDING
        {
            if finding == "map_group" && GROUP_BYTES == PAGE
            {
                continue;
            }
            let (_, take) = TAKING
                .into_iter()
                .find(|&(name, _)| name == taking)
                .expect("an edit");
            for moment in [Some(Moment::Unlocked), Some(Moment::Invalidating), None]
            {
                let space = Watched::new(LEVELS[0]);
                space.map(space.base, 1, FRAMES, RW);
                space.rounds();
                if let Some(moment) = moment
                {
                    space.meanwhile.set(Some((moment, 0..1, find)));
                    take(&space);
                    assert!(space.meanwhile.take().is_none(), "{taking} holds the lock");
                    let rounds = space.rounds();
                    assert_eq!(rounds.len(), 2, "{finding} during {taking}: {rounds:?}");
                    // The one that finds ends first.
                    assert_eq!(rounds.first().map(|round| round.1), Some(cpus), "{finding}");
                    assert_eq!(space.most_in_flight.get(), 1, "{finding} changed nothing");
                }
                else
                {
                    take(&space);
                    space.rounds();
                    find(&space);
                    assert_eq!(space.rounds(), [], "{finding} after {taking}");
                }
                space.at_rest();
            }
        }
    }

    // Defect caught: an edit of pages no other edit has in flight that interrupts
    // the CPUs of the space, as a map of fresh pages beside another CPU's unmap
    // would; and one that owes nothing though a single page of its span is in
    // flight, the first or the last.
    #[test]
    fn an_edit_owes_only_for_a_span_in_flight_that_meets_its_own()
    {
        // The pages from 8 to 11 are in flight.
        let edits: [(Range<u64>, bool, PageEdit); 4] = [
            (4..8, false, |space| {
                space.map(space.base + 4 * PAGE, 4, FRAMES, RW);
            }),
            (4..9, true, |space| {
                space.map(space.base + 4 * PAGE, 5, FRAMES, RW);
            }),
            (11..15, true, |space| {
                space.map(space.base + 11 * PAGE, 4, FRAMES, RW);
            }),
            (12..16, false, |space| {
                space.map(space.base + 12 * PAGE, 4, FRAMES, RW);
            }),
        ];
        for (pages, owes, edit) in edits
        {
            for moment in [Moment::Unlocked, Moment::Invalidating]
            {
                let space = Watched::new(LEVELS[0]);
                let taken = space.base + 8 * PAGE;
                space.map(taken, 4, FRAMES, RW);
                space.rounds();
                space.meanwhile.set(Some((moment, pages.clone(), edit)));
                space.piece(taken, 4).unmap_span(EmptyTables::Keep);
                assert!(space.meanwhile.take().is_none());
                assert_eq!(space.rounds().len(), 1 + usize::from(owes));
                space.at_rest();
            }
        }
    }

    // Defect caught: an edit that recorded its span beside another's, which it
    // settles on a path of its own, and takes it back before its invalidation has
    // returned.
    #[test]
    fn a_span_recorded_beside_another_stays_until_its_invalidation_has_returned()
    {
        let space = Watched::new(LEVELS[0]);
        let other = space.base + 8 * PAGE;
        space.map(space.base, 1, FRAMES, RW);
        space.map(other, 1, FRAMES + 2 * PAGE, RW);
        space.rounds();
        space
            .meanwhile
            .set(Some((Moment::Invalidating, 0..1, |space| {
                space
                    .meanwhile
                    .set(Some((Moment::Invalidating, 0..1, unmap_first)));
                unmap_first(space);
            })));
        space.piece(other, 1).unmap_span(EmptyTables::Keep);
        assert!(space.meanwhile.take().is_none());
        assert_eq!(
            space.rounds().len(),
            3,
            "the edit that finds, and both others"
        );
        assert_eq!(space.most_in_flight.get(), 2);
        space.at_rest();
    }

    // Defect caught: an edit that drains a full batch, clears more, and releases
    // the lock without saying that it owes an invalidation again.
    #[test]
    fn an_edit_that_drained_a_batch_still_says_what_it_owes()
    {
        let space = Watched::new(LEVELS[0]);
        let pages = RELEASE_RUNS + 2;
        // No two frames are contiguous, so each is a run of its own.
        for page in 0..pages as u64
        {
            space.map(space.base + page * PAGE, 1, FRAMES + 2 * page * PAGE, RW);
        }
        space.rounds();
        space.meanwhile.set(Some((
            Moment::Invalidating,
            0..RELEASE_RUNS as u64 + 2,
            |space| {
                space
                    .piece(space.base, RELEASE_RUNS + 2)
                    .unmap_span(EmptyTables::Keep);
            },
        )));
        space.piece(space.base, pages).unmap_span(EmptyTables::Keep);
        assert!(space.meanwhile.take().is_none());
        assert_eq!(space.rounds().len(), 3, "a drain, the other edit, the rest");
        space.at_rest();
    }

    // Defect caught: an upper-level entry removed with an invalidation that
    // leaves it cached, or, on x86-64, with a full flush where the ranged one
    // drops it.
    #[test]
    fn a_freed_table_is_invalidated_as_the_architecture_needs()
    {
        for level in LEVELS
        {
            let space = Watched::new(level);
            space.map(space.base, 2, FRAMES, RW);
            let freed = space.piece(space.base, 2).unmap_span(EmptyTables::Reclaim);
            space.at_rest();
            assert_eq!(freed, level, "the table of each level under the root");
            let want = if VA_INVAL_DROPS_TABLE_CACHES
            {
                Flush::Pages {
                    base: space.base,
                    pages: 2,
                }
            }
            else
            {
                Flush::Space
            };
            assert_eq!(space.rounds(), [(want, Cpus::All)]);
        }
    }

    // Defect caught: a ranged flush chosen for a table where it leaves the
    // table's entry cached, a promotion's or a split's, or past the ceiling.
    #[test]
    fn a_flush_is_the_narrowest_that_covers_what_is_owed()
    {
        const AT: u64 = 0x4000_0000;
        let ranged = |pages| Flush::Pages { base: AT, pages };
        for owed in [Owed::LeavesHere, Owed::LeavesElsewhere, Owed::Leaves]
        {
            for per_va in [PerVa::Leaf, PerVa::LeafAndTables]
            {
                let flush = |pages| flush_for(owed, AT, pages, per_va);
                assert_eq!(flush(1), Flush::Leaf(AT));
                assert_eq!(flush(2), ranged(2));
                assert_eq!(flush(RANGE_FLUSH_CEILING_PAGES), ranged(32));
                assert_eq!(flush(RANGE_FLUSH_CEILING_PAGES + 1), Flush::Space);
            }
        }
        // A one-page request carries the space's tag, and an INVPCID of one
        // address drops only the cached entries above that address.
        assert_eq!(
            flush_for(Owed::Tables, AT, 1, PerVa::LeafAndTables),
            ranged(1)
        );
        assert_eq!(
            flush_for(Owed::Tables, AT, 33, PerVa::LeafAndTables),
            Flush::Space
        );
        assert_eq!(flush_for(Owed::Tables, AT, 1, PerVa::Leaf), Flush::Space);
        assert_eq!(
            flush_for(Owed::Space, AT, 1, PerVa::LeafAndTables),
            Flush::Space
        );
    }

    #[test]
    fn a_release_batch_coalesces_runs_and_refuses_a_run_too_many()
    {
        let mut batch = ReleaseBatch::<2>::new();
        let frames = [FRAMES, FRAMES + PAGE, FRAMES + 2 * PAGE, FRAMES + 9 * PAGE];
        assert!(frames.iter().all(|&frame| batch.push(frame)));
        assert_eq!(batch.len, 2, "three contiguous frames form one run");
        assert!(!batch.push(FRAMES + 4 * PAGE));
        let mut released = Vec::new();
        batch.release(Flushed::of_no_cpu(), |phys| released.push(phys));
        assert_eq!(released, frames);
        assert_eq!(batch.len, 0);
    }
}
