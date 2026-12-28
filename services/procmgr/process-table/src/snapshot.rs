// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/snapshot.rs

//! The pure parts of `SNAPSHOT` (`services/procmgr/docs/ipc-interface.md`
//! § Label 33: `SNAPSHOT`): the layout built from what a capture finds
//! ([`Builder`]), the pages it copies ([`Outside`]), the writing of the
//! layout ([`LayoutWriter`]), how long it waits for the swap service
//! ([`SwapWait`]), and what a thread that does not read is ([`unread_thread`]).
//!
//! A space's user half has two authorities. memmgr's ledger holds every page
//! of a region the process registered, mapped or not: under the hold, memmgr
//! describes each region and each page of it (`memmgr_labels::CAPTURE_CHUNKS`),
//! and writes the bytes it holds into the first data pages of the object. The
//! kernel's page table holds every page outside the regions, which no pager
//! backs and which is mapped whenever it is in the space: the capture copies
//! the listed pages outside every region ([`Outside`]) into the next data
//! pages, in address order, a page whose copy failed taking none. The
//! [`Builder`] turns both into the object's regions and runs
//! (`ipc::procmgr_snapshot`) as they come, and is the model of the layout's
//! invariant: every page of every region and every listed page outside them
//! is covered by exactly one run, no run crosses a region's boundary, a page
//! of a region memmgr described no form of, or of a class this side does not
//! know, is absent, and the capture is complete when no run is.
//!
//! procmgr is a fatal service (docs/supervision.md § Fatal Services), so what
//! a target can make a capture cost it is bounded here: a run is joined to the
//! one before it as it is added, the regions and runs are at most
//! [`ENTRIES_MAX`] together, and each step takes time linear in what memmgr
//! described and the kernel listed.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use ipc::memmgr_capture::{
    Chunk, REGION_COMMITTED, REGION_NO_EVICT, REGION_PRIVATE, Region, RegionClass,
};
use ipc::procmgr_snapshot::{
    self, ENTRIES_MAX, HEADER_BYTES, Header, NO_OBJECT_PAGE, REGION_CLASS_SHIFT, RUN_ABSENT,
    RUN_IMAGE, RUN_ZERO, RegionEntry, Run, layout_pages,
};
use syscall_abi::{
    EXIT_FAULT_BASE, EXIT_RUN_LIMIT, PAGE_RUN_EXECUTE, PAGE_RUN_NO_COPY, PAGE_RUN_READ,
    PAGE_RUN_WRITE, PAGE_SIZE, PageRun, THREAD_STATE_ALIVE, THREAD_STATE_EXITED,
};

/// What a thread whose register image does not read while a capture holds its
/// space is ([`unread_thread`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unread
{
    /// It has exited, has not started, or is destroyed: a capture without it
    /// is a capture of the process as it stands.
    Absent,
    /// The process ends: nothing is captured.
    Ending,
    /// It runs, and the process has not ended: a registered thread of another
    /// address space, which the hold does not stop, or one of the process's
    /// on its way, in the kernel, to the end a declined fault gives it, which
    /// ends the process as it arrives. A short wait tells them apart.
    Running,
}

/// Which of a process's threads procmgr knows a thread is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role
{
    /// The main thread, which procmgr started in the process's space.
    Main,
    /// A registered thread, which may run in another space
    /// (`services/procmgr/docs/ipc-interface.md` § Label 22:
    /// `REGISTER_THREAD`), so neither its running nor its fault says that the
    /// process ends.
    Registered,
}

/// Judge a thread that does not read under a capture's hold from `state`, its
/// `CAP_INFO_THREAD_STATE` answer, and from `end`, the held space's
/// `CAP_INFO_ASPACE_END` answer, asked after `state`, each `None` when the
/// cap was revoked: the kernel records a space's end before the exit of the
/// thread that ends it, so a thread read as exited of that end finds it
/// recorded.
///
/// The hold stops every thread of the space where it reads but one that runs
/// to its end: a thread whose fault's handler declined it.
#[must_use]
pub fn unread_thread(role: Role, state: Option<u64>, end: Option<u64>) -> Unread
{
    let main = role == Role::Main;
    if end != Some(0)
    {
        return Unread::Ending;
    }
    let Some(packed) = state
    else
    {
        return Unread::Absent;
    };
    let reason = packed & 0xFFFF_FFFF;
    match (packed >> 32) as u32
    {
        THREAD_STATE_ALIVE if main => Unread::Ending,
        THREAD_STATE_ALIVE => Unread::Running,
        THREAD_STATE_EXITED if main && (EXIT_FAULT_BASE..=EXIT_RUN_LIMIT).contains(&reason) =>
        {
            Unread::Ending
        }
        _ => Unread::Absent,
    }
}

/// What a refused request of a count makes of it ([`CountPass::refused`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// The process is gone.
    Ended,
    /// The count goes on, from the cursor it now stands at.
    Again,
    /// The count ends with what it has.
    Settled,
}

/// One count of a target's regions before its hold, over several requests to
/// memmgr, each from the cursor the reply before it gave.
///
/// The target runs, so it can put a region across that cursor between two
/// requests, and memmgr then refuses the cursor as it refuses a process it
/// does not know. Such a count starts again, [`Self::RESTARTS`] times at most:
/// a target that keeps changing its regions ends no capture and delays it by
/// that many counts alone. The count is an estimate, taken so that few frames
/// are requested under the hold, where the walk covers the rest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CountPass
{
    at: u64,
    unmapped: u64,
    on_disk: u64,
    restarts: u32,
}

impl CountPass
{
    /// How often one count starts again.
    pub const RESTARTS: u32 = 3;

    /// The cursor of the next request.
    #[must_use]
    pub const fn at(&self) -> u64
    {
        self.at
    }

    /// The pages counted that no mapping shows, and the chunks on disk.
    #[must_use]
    pub const fn found(&self) -> (u64, u64)
    {
        (self.unmapped, self.on_disk)
    }

    /// Add a reply that counted `unmapped` pages and `on_disk` chunks before
    /// the cursor `next`. `false` when the reply did not move forward, which
    /// memmgr's never does.
    #[must_use]
    pub const fn add(&mut self, next: u64, unmapped: u64, on_disk: u64) -> bool
    {
        self.unmapped = self.unmapped.saturating_add(unmapped);
        self.on_disk = self.on_disk.saturating_add(on_disk);
        let forward = next > self.at;
        self.at = next;
        forward
    }

    /// memmgr refused the request at the cursor; `end` is the
    /// `CAP_INFO_ASPACE_END` answer of the target's space, asked after the
    /// refusal, `None` when the space is gone. The first
    /// cursor lies below every region, so its refusal is the target's end.
    #[must_use]
    pub const fn refused(&mut self, end: Option<u64>) -> Refusal
    {
        if !matches!(end, Some(0)) || self.at == 0
        {
            return Refusal::Ended;
        }
        if self.restarts == Self::RESTARTS
        {
            return Refusal::Settled;
        }
        *self = Self {
            at: 0,
            unmapped: 0,
            on_disk: 0,
            restarts: self.restarts.saturating_add(1),
        };
        Refusal::Again
    }
}

/// Whether one seal names `held` grants and `granted` more
/// (`memmgr_labels::SEAL_OBJECT_MAX_GRANTS`): a capture's layout and data go
/// into one object, so the grants of both count.
#[must_use]
pub fn one_seal_names(held: usize, granted: usize) -> bool
{
    held.saturating_add(granted) as u64 <= ipc::memmgr_labels::SEAL_OBJECT_MAX_GRANTS
}

/// What an ask for a target's chunks on disk found since the ask before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask
{
    /// The swap service restored a chunk.
    Restored,
    /// It restored none.
    Stalled,
}

/// How long one capture still waits for the swap service, which restores the
/// target's chunks on disk while the capture asks for them again: at most
/// `stall_pauses` pauses in a row that restore none in each part of the
/// capture, and a total over all of them. procmgr trusts neither the service
/// nor the target to end the wait (docs/supervision.md § Fatal Services,
/// rule 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapWait
{
    left_ns: u64,
    stall_pauses: u32,
    stalled: u32,
    since: Option<u64>,
}

impl SwapWait
{
    /// A wait of `total_ms` milliseconds in all.
    #[must_use]
    pub const fn new(total_ms: u64, stall_pauses: u32) -> Self
    {
        Self {
            left_ns: total_ms.saturating_mul(1_000_000),
            stall_pauses,
            stalled: 0,
            since: None,
        }
    }

    /// Whether to pause and ask again, an ask that ended at `now_ns` having
    /// left chunks on disk and found `ask`. The time since the ask before
    /// counts toward the total, the pause and the ask both. Once the pauses in
    /// a row that restore nothing reach their bound, or the total is spent, it
    /// stays `false`, until [`Self::next_part`] for the first.
    #[must_use]
    pub fn goes_on(&mut self, ask: Ask, now_ns: u64) -> bool
    {
        if let Some(since) = self.since.replace(now_ns)
        {
            self.left_ns = self.left_ns.saturating_sub(now_ns.saturating_sub(since));
        }
        if self.stalled < self.stall_pauses
        {
            self.stalled = match ask
            {
                Ask::Restored => 0,
                Ask::Stalled => self.stalled.saturating_add(1),
            };
        }
        self.stalled < self.stall_pauses && self.left_ns > 0
    }

    /// No chunk is waited for: the time until the next ask that leaves one
    /// on disk is not the swap service's.
    pub const fn over(&mut self)
    {
        self.since = None;
    }

    /// The next part of the capture begins, with the pauses in a row that
    /// restore nothing counted anew.
    pub const fn next_part(&mut self)
    {
        self.since = None;
        self.stalled = 0;
    }
}

/// Pages a copy of `run` takes: its pages, but none for a `PAGE_RUN_NO_COPY`
/// run, which `SYS_THREAD_READ_MEM` refuses.
#[must_use]
pub const fn copied_pages(run: &PageRun) -> u64
{
    if run.prot & PAGE_RUN_NO_COPY == 0
    {
        run.pages
    }
    else
    {
        0
    }
}

/// The byte after the `pages` pages from `va`.
const fn end_of(va: u64, pages: u64) -> u64
{
    va.saturating_add(pages.saturating_mul(PAGE_SIZE))
}

/// A walk, in address order, of the parts of the listed runs outside every
/// region: the pages a capture copies from the space itself, since memmgr
/// describes every page of a region. The regions are passed over once in all.
#[derive(Default)]
pub struct Outside
{
    /// The first region that may end past the runs walked.
    next: usize,
}

impl Outside
{
    /// The next part of `run` outside every region of `regions` (ascending,
    /// disjoint), which `run` then starts past; `None` once no part is left.
    pub fn take(&mut self, regions: &[RegionEntry], run: &mut PageRun) -> Option<PageRun>
    {
        let end = end_of(run.va, run.pages);
        let mut at = run.va;
        while at < end
        {
            while regions
                .get(self.next)
                .is_some_and(|r| end_of(r.va, r.pages) <= at)
            {
                self.next = self.next.saturating_add(1);
            }
            let stop = match regions.get(self.next)
            {
                // Inside the region: its pages are memmgr's to describe.
                Some(r) if r.va <= at =>
                {
                    at = end_of(r.va, r.pages).min(end);
                    continue;
                }
                Some(r) => r.va.min(end),
                None => end,
            };
            let part = PageRun {
                va: at,
                pages: stop.saturating_sub(at) / PAGE_SIZE,
                prot: run.prot,
            };
            run.va = stop;
            run.pages = end.saturating_sub(stop) / PAGE_SIZE;
            return Some(part);
        }
        run.pages = 0;
        None
    }
}

/// Why the [`Builder`] refused what a capture found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// The heap refused an entry's room.
    Heap,
    /// The regions and runs would be more than [`ENTRIES_MAX`].
    Entries,
    /// memmgr described the regions, or the pages of one, out of address
    /// order.
    Order,
}

impl From<TryReserveError> for Refused
{
    fn from(_: TryReserveError) -> Self
    {
        Self::Heap
    }
}

/// The region whose pages memmgr is describing.
#[derive(Clone, Copy)]
struct Open
{
    region: Region,
    /// The first page of the region nothing described yet.
    at: u64,
    /// The runs inside the regions before this one's: none of its runs joins
    /// one of those.
    first: usize,
}

/// The form of a page of a region.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form
{
    /// Its bytes, at a data page.
    Bytes(u64),
    /// Zero.
    Zero,
    /// The image's, at an image object page.
    Image(u64),
    /// Absent.
    Absent,
}

/// The layout of a capture as it is built from what the capture finds, each
/// part in ascending address order: memmgr's descriptors of the regions
/// ([`Self::region`], [`Self::chunk`], [`Self::range`]), and the listed pages
/// outside them ([`Self::copied`], [`Self::device`]).
///
/// Outside the regions, a copied page has the data page its copy took, or is
/// absent; a `PAGE_RUN_NO_COPY` run has no object page and is not absent.
///
/// Inside a region, every page takes the region's protection, readable, and
/// one form: a written page of a chunk its data page; a backed page memmgr
/// did not write absent; any other page of a chunk or of a range the form the
/// region's class gives, [`RUN_ZERO`] for a demand or zero-object region,
/// [`RUN_IMAGE`] at its object page for the image's, and absent for another
/// object's, whose every page memmgr writes; a page no chunk or range covers
/// absent; and every page of a region of a class this side does not know
/// absent.
///
/// Adjacent runs of one region, or both outside every region, with one flag
/// word, whose pages follow one another in the object or which have none, are
/// joined as they are added, so the builder holds [`procmgr_snapshot::ENTRY_BYTES`]
/// for each entry of the final layout, and refuses more than [`ENTRIES_MAX`].
#[derive(Default)]
pub struct Builder
{
    regions: Vec<RegionEntry>,
    /// The runs inside the regions. Until [`Self::finish`] a run's object page
    /// is its data page.
    inside: Vec<Run>,
    /// The runs outside them, as `inside`.
    outside: Vec<Run>,
    open: Option<Open>,
    /// The data page past the last one written.
    data_pages: u64,
}

impl Builder
{
    /// The regions described.
    #[must_use]
    pub fn regions(&self) -> &[RegionEntry]
    {
        &self.regions
    }

    /// Add the region `region`, its pages described by the chunks and ranges
    /// after it. One memmgr repeats, asked for its first chunk again, adds
    /// nothing.
    ///
    /// # Errors
    /// [`Refused::Order`] when it starts below the end of the region before,
    /// or repeats its base with other arguments; else as [`Refused`].
    pub fn region(&mut self, region: &Region) -> Result<(), Refused>
    {
        if let Some(open) = self.open
        {
            if open.region == *region
            {
                return Ok(());
            }
            if region.va < open.region.end()
            {
                return Err(Refused::Order);
            }
        }
        self.close()?;
        self.room()?;
        self.regions.try_reserve(1)?;
        self.regions.push(entry(region));
        self.open = Some(Open {
            region: *region,
            at: region.va,
            first: self.inside.len(),
        });
        Ok(())
    }

    /// Add the chunk `chunk` of the region added last, its written pages at
    /// the data pages from `data` on. One in no region describes nothing.
    ///
    /// # Errors
    /// [`Refused::Order`] when it starts below the end of the chunk or range
    /// before; else as [`Refused`].
    pub fn chunk(&mut self, chunk: &Chunk, data: u64) -> Result<(), Refused>
    {
        // Counted whether or not a run names them: memmgr wrote them, and the
        // pages after follow them in the object.
        self.data_pages = self
            .data_pages
            .max(data.saturating_add(chunk.written_pages()));
        let Some((open, end)) = self.reach(chunk.va, chunk.end())?
        else
        {
            return Ok(());
        };
        let mut rank = 0u64;
        for i in 0..end.saturating_sub(chunk.va) / PAGE_SIZE
        {
            let page = end_of(chunk.va, i);
            let bit = |mask: u16| i < 16 && (u64::from(mask) >> i) & 1 != 0;
            let form = if bit(chunk.written)
            {
                let at = data.saturating_add(rank);
                rank = rank.saturating_add(1);
                Form::Bytes(at)
            }
            else if bit(chunk.backed)
            {
                Form::Absent
            }
            else
            {
                origin(&open.region, page)
            };
            self.span(&open, page, end_of(page, 1), form)?;
        }
        Ok(())
    }

    /// Add the `pages` pages from `va`, whole chunks with no entry, of the
    /// region added last. A range in no region describes nothing.
    ///
    /// # Errors
    /// As [`Self::chunk`].
    pub fn range(&mut self, va: u64, pages: u64) -> Result<(), Refused>
    {
        match self.reach(va, end_of(va, pages))?
        {
            Some((open, end)) => self.span(&open, va, end, origin(&open.region, va)),
            None => Ok(()),
        }
    }

    /// Add the page at `va`, outside every region, with protection `prot`:
    /// its copy at the data page `page`, or absent when the copy failed.
    ///
    /// # Errors
    /// [`Refused::Heap`] or [`Refused::Entries`].
    pub fn copied(&mut self, va: u64, prot: u64, page: Option<u64>) -> Result<(), Refused>
    {
        if let Some(page) = page
        {
            self.data_pages = self.data_pages.max(page.saturating_add(1));
        }
        self.push_outside(Run {
            va,
            pages: 1,
            flags: if page.is_some()
            {
                prot
            }
            else
            {
                prot | RUN_ABSENT
            },
            object_page: page.unwrap_or(NO_OBJECT_PAGE),
        })
    }

    /// Add `run`, a `PAGE_RUN_NO_COPY` run outside every region.
    ///
    /// # Errors
    /// As [`Self::copied`].
    pub fn device(&mut self, run: &PageRun) -> Result<(), Refused>
    {
        self.push_outside(Run {
            va: run.va,
            pages: run.pages,
            flags: run.prot,
            object_page: NO_OBJECT_PAGE,
        })
    }

    /// The layout, whose thread records, and checkpoint section when it has
    /// one, take `tail_bytes` after the runs, in the layout's pages.
    ///
    /// # Errors
    /// [`Refused::Heap`] or [`Refused::Entries`], for the rest of the last
    /// region.
    pub fn finish(mut self, tail_bytes: u64) -> Result<Layout, Refused>
    {
        self.close()?;
        let whole = |runs: &[Run]| runs.iter().all(|r| r.flags & RUN_ABSENT == 0);
        let complete = whole(&self.inside) && whole(&self.outside);
        Ok(Layout {
            // The entries are at most `ENTRIES_MAX`, so only the tail can
            // overflow, and no grant covers such a layout.
            layout_pages: layout_pages(self.entries(), tail_bytes).unwrap_or(u64::MAX),
            data_pages: self.data_pages,
            complete,
            regions: self.regions,
            inside: self.inside,
            outside: self.outside,
        })
    }

    /// The regions and runs added.
    fn entries(&self) -> u64
    {
        [self.regions.len(), self.inside.len(), self.outside.len()]
            .into_iter()
            .fold(0, |n, len| n.saturating_add(len as u64))
    }

    /// That one more entry may be added.
    fn room(&self) -> Result<(), Refused>
    {
        if self.entries() < ENTRIES_MAX
        {
            Ok(())
        }
        else
        {
            Err(Refused::Entries)
        }
    }

    /// The open region, and the end inside it of the chunk or range
    /// `[va, end)`, the pages before it that nothing described added absent;
    /// `None` when it lies in no region, or in one of a class this side does
    /// not know, whose pages are absent whatever memmgr says of them.
    fn reach(&mut self, va: u64, end: u64) -> Result<Option<(Open, u64)>, Refused>
    {
        let Some(open) = self.open.filter(|o| va < o.region.end())
        else
        {
            return Ok(None);
        };
        if va < open.at
        {
            return Err(Refused::Order);
        }
        if matches!(open.region.class, RegionClass::Unknown(_))
        {
            return Ok(None);
        }
        self.span(&open, open.at, va, Form::Absent)?;
        let end = end.min(open.region.end()).max(va);
        self.open = Some(Open { at: end, ..open });
        Ok(Some((open, end)))
    }

    /// End the open region: its pages that nothing described are absent.
    fn close(&mut self) -> Result<(), Refused>
    {
        match self.open.take()
        {
            Some(open) => self.span(&open, open.at, open.region.end(), Form::Absent),
            None => Ok(()),
        }
    }

    /// Add the pages `[va, end)` of the region `open`, of form `form` from
    /// their first: bytes or image pages that follow one another.
    fn span(&mut self, open: &Open, va: u64, end: u64, form: Form) -> Result<(), Refused>
    {
        let pages = end.saturating_sub(va) / PAGE_SIZE;
        if pages == 0
        {
            return Ok(());
        }
        let prot = (open.region.prot & (PAGE_RUN_WRITE | PAGE_RUN_EXECUTE)) | PAGE_RUN_READ;
        let (flags, object_page) = match form
        {
            Form::Bytes(page) => (prot, page),
            Form::Zero => (prot | RUN_ZERO, NO_OBJECT_PAGE),
            Form::Image(page) => (prot | RUN_IMAGE, page),
            Form::Absent => (prot | RUN_ABSENT, NO_OBJECT_PAGE),
        };
        let run = Run {
            va,
            pages,
            flags,
            object_page,
        };
        if self.inside.len() > open.first && join(&mut self.inside, &run)
        {
            return Ok(());
        }
        self.room()?;
        self.inside.try_reserve(1)?;
        self.inside.push(run);
        Ok(())
    }

    /// Add `run`, outside every region.
    fn push_outside(&mut self, run: Run) -> Result<(), Refused>
    {
        if join(&mut self.outside, &run)
        {
            return Ok(());
        }
        self.room()?;
        self.outside.try_reserve(1)?;
        self.outside.push(run);
        Ok(())
    }
}

/// The form the class of `region` gives its page at `va`.
fn origin(region: &Region, va: u64) -> Form
{
    match region.class
    {
        RegionClass::Demand | RegionClass::Zero => Form::Zero,
        RegionClass::Image => Form::Image(
            region
                .first_page
                .saturating_add(va.saturating_sub(region.va) / PAGE_SIZE),
        ),
        RegionClass::Object | RegionClass::Unknown(_) => Form::Absent,
    }
}

/// Join `run` to the last of `runs` when it continues it: it starts where
/// that one ends, with its flags, and its pages follow that one's in the
/// object, or in the image, or neither has any.
fn join(runs: &mut [Run], run: &Run) -> bool
{
    let Some(last) = runs.last_mut()
    else
    {
        return false;
    };
    let pages_follow = if last.object_page == NO_OBJECT_PAGE
    {
        run.object_page == NO_OBJECT_PAGE
    }
    else
    {
        last.object_page.checked_add(last.pages) == Some(run.object_page)
    };
    let joins = end_of(last.va, last.pages) == run.va && last.flags == run.flags && pages_follow;
    if joins
    {
        last.pages = last.pages.saturating_add(run.pages);
    }
    joins
}

/// The layout entry of `region`.
fn entry(region: &Region) -> RegionEntry
{
    let class = match region.class
    {
        RegionClass::Demand => procmgr_snapshot::REGION_DEMAND,
        RegionClass::Image => procmgr_snapshot::REGION_IMAGE,
        RegionClass::Zero => procmgr_snapshot::REGION_ZERO,
        RegionClass::Object => procmgr_snapshot::REGION_OBJECT,
        RegionClass::Unknown(code) => code,
    };
    let mut flags = (region.prot & 0xFF) | ((class & 0xF) << REGION_CLASS_SHIFT);
    for (wire, bit) in [
        (REGION_COMMITTED, procmgr_snapshot::REGION_COMMIT),
        (REGION_NO_EVICT, procmgr_snapshot::REGION_NO_EVICT),
        (REGION_PRIVATE, procmgr_snapshot::REGION_PRIVATE),
    ]
    {
        if region.flags & wire != 0
        {
            flags |= bit;
        }
    }
    RegionEntry {
        va: region.va,
        pages: region.pages,
        flags,
        first_page: region.first_page,
    }
}

/// The layout of a capture: its regions and runs, in ascending address
/// order, and what the header says of them.
#[derive(Debug, PartialEq, Eq)]
pub struct Layout
{
    /// The regions, as `ipc::procmgr_snapshot::RegionEntry` entries.
    pub regions: Vec<RegionEntry>,
    /// The runs inside the regions, and those outside them, their bytes
    /// placed from the first data page ([`Self::runs`]).
    inside: Vec<Run>,
    outside: Vec<Run>,
    /// Pages of the layout itself.
    pub layout_pages: u64,
    /// Data pages the runs use, after the layout's.
    pub data_pages: u64,
    /// No run is absent.
    pub complete: bool,
}

impl Layout
{
    /// How many runs the layout has.
    #[must_use]
    pub fn run_count(&self) -> u64
    {
        (self.inside.len() as u64).saturating_add(self.outside.len() as u64)
    }

    /// The runs, as `ipc::procmgr_snapshot::Run` entries in ascending address
    /// order, their bytes placed after the layout's pages.
    pub fn runs(&self) -> impl Iterator<Item = Run> + '_
    {
        let mut inside = self.inside.iter().copied().peekable();
        let mut outside = self.outside.iter().copied().peekable();
        core::iter::from_fn(move || {
            let mut run = match (inside.peek(), outside.peek())
            {
                (Some(a), Some(b)) if b.va < a.va => outside.next(),
                (Some(_), _) => inside.next(),
                (None, _) => outside.next(),
            }?;
            if run.has_bytes()
            {
                run.object_page = run.object_page.saturating_add(self.layout_pages);
            }
            Some(run)
        })
    }
}

/// Bytes of a page, as a `usize`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a page's 4096 bytes fit every target's `usize`"
)]
const PAGE_BYTES: usize = PAGE_SIZE as usize;

/// Whole pages of zeros in the heap, on a page's boundary, as
/// `SYS_MEMORY_WRITE` reads its source: the bytes from the first boundary in a
/// block of a page more.
pub struct Pages
{
    block: Vec<u8>,
    start: usize,
    count: usize,
}

impl Pages
{
    /// `count` pages of zeros; `None` when the heap refuses their room.
    #[must_use]
    pub fn zeroed(count: usize) -> Option<Self>
    {
        let bytes = count.checked_add(1)?.checked_mul(PAGE_BYTES)?;
        let mut block: Vec<u8> = Vec::new();
        block.try_reserve_exact(bytes).ok()?;
        // Within the room reserved, so the block stays where it is, and
        // nothing grows it later.
        block.resize(bytes, 0);
        let start = block.as_ptr().align_offset(PAGE_BYTES);
        (start < PAGE_BYTES).then_some(Self {
            block,
            start,
            count,
        })
    }

    /// How many pages there are.
    #[must_use]
    pub const fn count(&self) -> usize
    {
        self.count
    }

    /// The bytes of the `n` pages from page `first`; none when there are not
    /// so many.
    #[must_use]
    pub fn get(&self, first: usize, n: usize) -> &[u8]
    {
        self.span(first, n)
            .and_then(|(from, to)| self.block.get(from..to))
            .unwrap_or_default()
    }

    /// The bytes of page `index`, to write; none past the last.
    pub fn page_mut(&mut self, index: usize) -> &mut [u8]
    {
        self.span(index, 1)
            .and_then(|(from, to)| self.block.get_mut(from..to))
            .unwrap_or_default()
    }

    fn span(&self, first: usize, n: usize) -> Option<(usize, usize)>
    {
        let end = first.checked_add(n).filter(|end| *end <= self.count)?;
        let at = |page: usize| page.checked_mul(PAGE_BYTES)?.checked_add(self.start);
        Some((at(first)?, at(end)?))
    }
}

/// Why a [`LayoutWriter`] wrote no more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError<E>
{
    /// The bytes would run past the layout's pages.
    Room,
    /// The sink refused a page.
    Sink(E),
}

/// The bytes of a layout as they are written, a page at a time, so procmgr
/// holds two pages of the layout and maps none of the object's: what follows
/// the header in order ([`Self::put`]), then the header ([`Self::finish`]),
/// whose words are known last. A sink takes each page with its index in the
/// object.
pub struct LayoutWriter
{
    /// The layout's first page, kept for the header, then the page being
    /// filled past it.
    held: Pages,
    /// The next byte's offset in the object.
    at: u64,
    /// Pages of the layout.
    pages: u64,
}

impl LayoutWriter
{
    /// A writer of a layout of `pages` pages, at the byte after its header;
    /// `None` when the heap refuses the two pages it holds.
    #[must_use]
    pub fn new(pages: u64) -> Option<Self>
    {
        Some(Self {
            held: Pages::zeroed(2)?,
            at: HEADER_BYTES as u64,
            pages,
        })
    }

    /// Write `bytes` after those written.
    ///
    /// # Errors
    /// [`WriteError`]; the layout is not whole then.
    pub fn put<E>(
        &mut self,
        mut bytes: &[u8],
        sink: &mut impl FnMut(u64, &[u8]) -> Result<(), E>,
    ) -> Result<(), WriteError<E>>
    {
        while !bytes.is_empty()
        {
            let index = self.at / PAGE_SIZE;
            if index >= self.pages
            {
                return Err(WriteError::Room);
            }
            let from = usize::try_from(self.at % PAGE_SIZE).unwrap_or(PAGE_BYTES);
            let room = self
                .held
                .page_mut(usize::from(index != 0))
                .get_mut(from..)
                .ok_or(WriteError::Room)?;
            let n = room.len().min(bytes.len());
            let (part, rest) = bytes.split_at(n);
            for (slot, byte) in room.iter_mut().zip(part)
            {
                *slot = *byte;
            }
            bytes = rest;
            self.at = self.at.saturating_add(n as u64);
            if self.at.is_multiple_of(PAGE_SIZE) && index != 0
            {
                self.flush(index, sink)?;
            }
        }
        Ok(())
    }

    /// Write the page begun, zeros over what is left of the layout's pages,
    /// then the first page, with `header` at its start.
    ///
    /// # Errors
    /// As [`Self::put`].
    pub fn finish<E>(
        mut self,
        header: &Header,
        sink: &mut impl FnMut(u64, &[u8]) -> Result<(), E>,
    ) -> Result<(), WriteError<E>>
    {
        // The page being filled holds zeros past the bytes put, and nothing
        // but zeros once it is written.
        for index in (self.at / PAGE_SIZE).max(1)..self.pages
        {
            self.flush(index, sink)?;
        }
        header
            .encode(self.held.page_mut(0))
            .ok_or(WriteError::Room)?;
        sink(0, self.held.get(0, 1)).map_err(WriteError::Sink)
    }

    /// Hand the page being filled to `sink` as page `index`, and zero it.
    fn flush<E>(
        &mut self,
        index: u64,
        sink: &mut impl FnMut(u64, &[u8]) -> Result<(), E>,
    ) -> Result<(), WriteError<E>>
    {
        sink(index, self.held.get(1, 1)).map_err(WriteError::Sink)?;
        self.held.page_mut(1).fill(0);
        Ok(())
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use alloc::vec;
    use syscall_abi::{
        EXIT_KILLED, EXIT_VOLUNTARY, MAP_EXECUTABLE, MAP_READ, MAP_WRITABLE, THREAD_STATE_CREATED,
    };

    const P: u64 = PAGE_SIZE;
    const RW: u64 = PAGE_RUN_READ | PAGE_RUN_WRITE;
    const RX: u64 = PAGE_RUN_READ | PAGE_RUN_EXECUTE;
    const NONE: u64 = NO_OBJECT_PAGE;

    // Defect caught: a capture that seals the image of a process whose thread
    // a declined fault ends under the hold as a live process's; that fails for
    // a thread that had exited, or had not started, before it; or that takes a
    // running or faulted registered thread of another address space for the
    // process's end, so that every capture of a live process fails.
    #[test]
    fn a_process_ends_by_its_space_or_its_main_thread_alone()
    {
        let packed = |state: u32, reason: u64| Some((u64::from(state) << 32) | reason);
        let faulted = [EXIT_FAULT_BASE, EXIT_FAULT_BASE + 14, EXIT_RUN_LIMIT]
            .map(|reason| packed(THREAD_STATE_EXITED, reason));
        let gone = [
            None,
            packed(THREAD_STATE_CREATED, 0),
            packed(THREAD_STATE_EXITED, EXIT_VOLUNTARY),
            packed(THREAD_STATE_EXITED, 7),
            packed(THREAD_STATE_EXITED, EXIT_KILLED),
        ];
        let alive = packed(THREAD_STATE_ALIVE, 0);
        for state in faulted.into_iter().chain(gone).chain([alive])
        {
            for role in [Role::Main, Role::Registered]
            {
                for end in [None, Some(1 << 63)]
                {
                    assert_eq!(
                        unread_thread(role, state, end),
                        Unread::Ending,
                        "{state:x?}"
                    );
                }
            }
        }
        for state in faulted
        {
            assert_eq!(
                unread_thread(Role::Main, state, Some(0)),
                Unread::Ending,
                "{state:x?}"
            );
            assert_eq!(
                unread_thread(Role::Registered, state, Some(0)),
                Unread::Absent,
                "{state:x?}"
            );
        }
        for state in gone
        {
            assert_eq!(
                unread_thread(Role::Main, state, Some(0)),
                Unread::Absent,
                "{state:x?}"
            );
            assert_eq!(
                unread_thread(Role::Registered, state, Some(0)),
                Unread::Absent,
                "{state:x?}"
            );
        }
        assert_eq!(unread_thread(Role::Main, alive, Some(0)), Unread::Ending);
        assert_eq!(
            unread_thread(Role::Registered, alive, Some(0)),
            Unread::Running
        );
    }

    // Defect caught: the capture of a process that lives, whose regions change
    // between two requests of its count, failing as if the process had ended;
    // or a target that keeps changing them holding its capture for good.
    #[test]
    fn a_count_whose_cursor_is_refused_starts_again_a_bounded_number_of_times()
    {
        let mut pass = CountPass::default();
        for _ in 0..CountPass::RESTARTS
        {
            assert_eq!(pass.at(), 0);
            assert_eq!(pass.found(), (0, 0));
            assert!(pass.add(0x1000, 3, 1));
            assert!(pass.add(0x5000, 4, 0));
            assert_eq!(pass.found(), (7, 1));
            assert_eq!(pass.refused(Some(0)), Refusal::Again);
        }
        assert!(pass.add(0x3000, 5, 2));
        assert_eq!(pass.refused(Some(0)), Refusal::Settled);
        assert_eq!(pass.found(), (5, 2));
        // The next count of the capture starts afresh.
        assert_eq!(CountPass::default().refused(Some(1 << 63)), Refusal::Ended);
    }

    #[test]
    fn a_count_refused_at_its_start_or_of_an_ended_space_is_the_targets_end()
    {
        let mut pass = CountPass::default();
        assert_eq!(pass.refused(Some(0)), Refusal::Ended);
        assert!(pass.add(0x1000, 1, 0));
        assert_eq!(pass.refused(None), Refusal::Ended);
        // A reply that stands still, or goes back, would loop.
        assert!(!pass.add(0x1000, 0, 0));
        assert!(!pass.add(0x800, 0, 0));
    }

    // Defect caught: the layout's grants counted apart from the data's, so one
    // capture holds the capabilities of two seals.
    #[test]
    fn the_layout_and_the_data_share_one_seals_grants()
    {
        let max = usize::try_from(ipc::memmgr_labels::SEAL_OBJECT_MAX_GRANTS).unwrap();
        assert!(one_seal_names(0, max));
        assert!(one_seal_names(max - 1, 1));
        assert!(!one_seal_names(max, 1));
        assert!(!one_seal_names(max - 1, 2));
        assert!(!one_seal_names(usize::MAX, 1));
    }

    const MS: u64 = 1_000_000;

    // Defect caught: a swap service that restores one chunk just inside each
    // stall bound holding a capture, and a held target, for as long as the
    // target has chunks on disk.
    #[test]
    fn a_swap_service_that_restores_a_chunk_now_and_then_ends_the_wait_at_the_total()
    {
        let mut wait = SwapWait::new(1_000, 10);
        let (mut now, mut asks) = (5_000 * MS, 0u64);
        while wait.goes_on(
            if asks % 9 == 0
            {
                Ask::Restored
            }
            else
            {
                Ask::Stalled
            },
            now,
        )
        {
            now += 10 * MS;
            asks += 1;
        }
        assert_eq!(asks, 100);
        // The total is spent for the next part of the capture too.
        wait.next_part();
        assert!(!wait.goes_on(Ask::Restored, now));
    }

    #[test]
    fn a_swap_service_that_restores_nothing_ends_the_wait_at_the_stall_bound()
    {
        let mut wait = SwapWait::new(1_000_000, 3);
        assert!(wait.goes_on(Ask::Restored, 0));
        assert!(wait.goes_on(Ask::Stalled, 1));
        assert!(wait.goes_on(Ask::Stalled, 2));
        assert!(!wait.goes_on(Ask::Stalled, 3));
        // Another chunk, in the same part, is not waited for again.
        wait.over();
        assert!(!wait.goes_on(Ask::Restored, 4));
        wait.next_part();
        assert!(wait.goes_on(Ask::Restored, 5));
    }

    #[test]
    fn the_time_between_waits_is_not_the_swap_services()
    {
        let mut wait = SwapWait::new(10, 100);
        assert!(wait.goes_on(Ask::Restored, 0));
        assert!(wait.goes_on(Ask::Restored, 9 * MS));
        wait.over();
        assert!(wait.goes_on(Ask::Restored, 1_000 * MS));
        assert!(!wait.goes_on(Ask::Restored, 1_001 * MS));
    }

    /// A chunk, and the data page of its first written page.
    #[derive(Clone, Copy)]
    struct Placed
    {
        chunk: Chunk,
        data: u64,
    }

    /// What memmgr described of a space's regions, each list ascending.
    #[derive(Default)]
    struct Described
    {
        regions: Vec<Region>,
        chunks: Vec<Placed>,
        ranges: Vec<(u64, u64)>,
    }

    /// A layout with its runs as a reader finds them.
    #[derive(Debug)]
    struct Flat
    {
        regions: Vec<RegionEntry>,
        runs: Vec<Run>,
        layout_pages: u64,
        data_pages: u64,
        complete: bool,
    }

    /// A builder given `d` as memmgr describes it: each region, then its
    /// chunks and ranges in address order.
    fn described(d: &Described) -> Builder
    {
        let mut b = Builder::default();
        for r in &d.regions
        {
            b.region(r).unwrap();
            let inside = |va: u64| va >= r.va && va < r.end();
            let mut items: Vec<(u64, Result<Placed, u64>)> = d
                .chunks
                .iter()
                .filter(|p| inside(p.chunk.va))
                .map(|p| (p.chunk.va, Ok(*p)))
                .chain(
                    d.ranges
                        .iter()
                        .filter(|(va, _)| inside(*va))
                        .map(|&(va, pages)| (va, Err(pages))),
                )
                .collect();
            items.sort_unstable_by_key(|(va, _)| *va);
            for (va, item) in items
            {
                match item
                {
                    Ok(p) => b.chunk(&p.chunk, p.data).unwrap(),
                    Err(pages) => b.range(va, pages).unwrap(),
                }
            }
        }
        b
    }

    /// The parts of `listed` outside the regions `regions`.
    fn outside(listed: &[PageRun], regions: &[Region]) -> Vec<PageRun>
    {
        let entries: Vec<RegionEntry> = regions.iter().map(entry).collect();
        let mut walk = Outside::default();
        let mut out = Vec::new();
        for run in listed
        {
            let mut run = *run;
            while let Some(part) = walk.take(&entries, &mut run)
            {
                out.push(part);
            }
        }
        out
    }

    /// The layout of `d` with the pages of `listed` outside its regions
    /// copied from data page `first_copy` on, but those at `failed`.
    fn layout(
        listed: &[PageRun],
        first_copy: u64,
        failed: &[u64],
        d: &Described,
        tail_bytes: u64,
    ) -> Flat
    {
        let mut b = described(d);
        let mut data = first_copy;
        for run in outside(listed, &d.regions)
        {
            if run.prot & PAGE_RUN_NO_COPY != 0
            {
                b.device(&run).unwrap();
                continue;
            }
            for i in 0..run.pages
            {
                let va = run.va + i * P;
                let page = (!failed.contains(&va)).then_some(data);
                b.copied(va, run.prot, page).unwrap();
                data += u64::from(page.is_some());
            }
        }
        let l = b.finish(tail_bytes).unwrap();
        let runs: Vec<Run> = l.runs().collect();
        assert_eq!(runs.len() as u64, l.run_count());
        Flat {
            runs,
            layout_pages: l.layout_pages,
            data_pages: l.data_pages,
            complete: l.complete,
            regions: l.regions,
        }
    }

    fn listed(va: u64, pages: u64, prot: u64) -> PageRun
    {
        PageRun { va, pages, prot }
    }

    fn region(va: u64, pages: u64, class: RegionClass, prot: u64, first_page: u64) -> Region
    {
        Region {
            va,
            pages,
            class,
            prot,
            flags: 0,
            first_page,
        }
    }

    fn placed(va: u64, pages: u64, backed: u16, written: u16, data: u64) -> Placed
    {
        Placed {
            chunk: Chunk {
                va,
                pages,
                backed,
                written,
                pending: false,
            },
            data,
        }
    }

    fn run(va: u64, pages: u64, flags: u64, object_page: u64) -> Run
    {
        Run {
            va,
            pages,
            flags,
            object_page,
        }
    }

    /// The layout of `d` with nothing listed outside its regions.
    fn regions_only(d: &Described) -> Flat
    {
        layout(&[], 0, &[], d, 0)
    }

    /// The layout invariant: runs ascending and disjoint, every page of every
    /// region covered by runs of that region alone with its protection, no
    /// run outside the regions but on a listed page, bytes in distinct object
    /// pages, and complete exactly when no run is absent.
    fn check(l: &Flat, listed: &[PageRun])
    {
        for pair in l.runs.windows(2)
        {
            assert!(pair[0].va + pair[0].pages * P <= pair[1].va, "{pair:?}");
        }
        for r in &l.regions
        {
            let end = r.va + r.pages * P;
            let prot = (r.flags & (PAGE_RUN_WRITE | PAGE_RUN_EXECUTE)) | PAGE_RUN_READ;
            let inside: Vec<&Run> = l
                .runs
                .iter()
                .filter(|x| x.va < end && x.va + x.pages * P > r.va)
                .collect();
            let covered: u64 = inside.iter().map(|x| x.pages).sum();
            assert_eq!(covered, r.pages, "region {r:?} not covered once");
            for x in inside
            {
                assert!(
                    x.va >= r.va && x.va + x.pages * P <= end,
                    "{x:?} crosses {r:?}"
                );
                assert_eq!(x.flags & 0b111, prot, "{x:?} in {r:?}");
                let forms = x.flags & (RUN_ABSENT | RUN_ZERO | RUN_IMAGE);
                assert!(forms.count_ones() <= 1, "{x:?}");
            }
        }
        for x in &l.runs
        {
            let in_region = l
                .regions
                .iter()
                .any(|r| x.va >= r.va && x.va < r.va + r.pages * P);
            if !in_region
            {
                assert!(
                    listed
                        .iter()
                        .any(|s| x.va >= s.va && x.va + x.pages * P <= s.va + s.pages * P),
                    "{x:?} outside every region and listing"
                );
            }
        }
        let mut pages: Vec<u64> = l
            .runs
            .iter()
            .filter(|x| x.has_bytes())
            .flat_map(|x| x.object_page..x.object_page + x.pages)
            .collect();
        let n = pages.len();
        pages.sort_unstable();
        pages.dedup();
        assert_eq!(pages.len(), n, "two pages share an object page");
        assert!(
            pages
                .iter()
                .all(|&p| p >= l.layout_pages && p < l.layout_pages + l.data_pages)
        );
        assert_eq!(l.complete, l.runs.iter().all(|x| x.flags & RUN_ABSENT == 0));
    }

    // Defect caught: a build whose heap follows the pages of the target
    // instead of the entries of its layout.
    #[test]
    fn a_page_that_continues_the_last_run_takes_no_entry()
    {
        let mut b = Builder::default();
        b.region(&region(
            0x100_0000,
            1 << 12,
            RegionClass::Demand,
            MAP_WRITABLE,
            0,
        ))
        .unwrap();
        for i in 0..256
        {
            let p = placed(0x100_0000 + i * 16 * P, 16, 0xFFFF, 0xFFFF, i * 16);
            b.chunk(&p.chunk, p.data).unwrap();
            assert_eq!(b.entries(), 2);
        }
        for i in 0..1_000
        {
            b.copied(0x1_0000 + i * P, RW, Some((1 << 12) + i)).unwrap();
            assert_eq!(b.entries(), 3);
        }
        // Another protection, and a page after a gap, take one each.
        b.copied(0x1_0000 + 1_000 * P, RX, Some(5_096)).unwrap();
        b.copied(0x1_0000 + 1_002 * P, RX, Some(5_097)).unwrap();
        assert_eq!(b.entries(), 5);
        assert_eq!(copied_pages(&listed(0x1000, 7, RW)), 7);
        assert_eq!(copied_pages(&listed(0x1000, 7, RW | PAGE_RUN_NO_COPY)), 0);
    }

    // Defect caught: a target whose layout takes procmgr's heap past any
    // bound.
    #[test]
    fn a_layout_past_its_most_entries_is_refused()
    {
        let mut b = Builder::default();
        // Every second page, so none joins.
        for i in 0..ENTRIES_MAX
        {
            b.copied(0x1000 + 2 * i * P, RW, None).unwrap();
        }
        let next = 0x1000 + 2 * ENTRIES_MAX * P;
        assert_eq!(b.copied(next, RW, None), Err(Refused::Entries));
        assert_eq!(
            b.region(&region(next, 1, RegionClass::Zero, RW, 0)),
            Err(Refused::Entries)
        );
        // A page that joins the last run still fits, and the layout stands.
        b.copied(next - P, RW, None).unwrap();
        let l = b.finish(0).unwrap();
        assert_eq!(l.run_count(), ENTRIES_MAX);

        let mut b = Builder::default();
        b.region(&region(0x1000, 1 << 32, RegionClass::Demand, RW, 0))
            .unwrap();
        // Two runs a chunk: its first page, and the zero pages after it.
        let mut refused = None;
        for i in 0..ENTRIES_MAX
        {
            let p = placed(0x1000 + i * 16 * P, 16, 1, 1, i);
            if let Err(e) = b.chunk(&p.chunk, p.data)
            {
                refused = Some((i, e));
                break;
            }
        }
        assert_eq!(refused, Some((ENTRIES_MAX / 2 - 1, Refused::Entries)));
    }

    #[test]
    fn a_descriptor_out_of_order_is_refused_and_a_repeated_region_adds_nothing()
    {
        let mut b = Builder::default();
        let r = region(0x10000, 32, RegionClass::Demand, RW, 0);
        b.region(&r).unwrap();
        b.region(&r).unwrap();
        assert_eq!(b.regions().len(), 1);
        assert_eq!(
            b.region(&region(0x10000, 16, RegionClass::Demand, RW, 0)),
            Err(Refused::Order)
        );
        assert_eq!(
            b.region(&region(0x20000, 16, RegionClass::Demand, RW, 0)),
            Err(Refused::Order)
        );
        b.range(0x10000, 16).unwrap();
        assert_eq!(b.range(0x10000, 16), Err(Refused::Order));
        assert_eq!(
            b.chunk(&placed(0x18000, 16, 1, 1, 0).chunk, 0),
            Err(Refused::Order)
        );
        b.chunk(&placed(0x20000, 16, 1, 1, 0).chunk, 0).unwrap();
        b.region(&region(0x30000, 16, RegionClass::Demand, RW, 0))
            .unwrap();
    }

    /// The bytes a [`LayoutWriter`] of `pages` pages hands on for `parts`
    /// after `header`, each page once.
    fn written(pages: u64, header: &Header, parts: &[&[u8]]) -> Result<Vec<u8>, WriteError<()>>
    {
        let mut out: Vec<Option<Vec<u8>>> = vec![None; usize::try_from(pages).unwrap()];
        let mut sink = |index: u64, page: &[u8]| {
            let slot = &mut out[usize::try_from(index).unwrap()];
            assert!(slot.is_none(), "page {index} written twice");
            *slot = Some(page.to_vec());
            Ok(())
        };
        let mut w = LayoutWriter::new(pages).unwrap();
        for part in parts
        {
            w.put(part, &mut sink)?;
        }
        w.finish(header, &mut sink)?;
        Ok(out.into_iter().flat_map(|p| p.unwrap()).collect())
    }

    // Defect caught: a layout with an entry torn at a page's end, or a page of
    // it left as the account granted it.
    #[test]
    fn a_layout_is_written_whole_across_its_pages()
    {
        let header = Header {
            flags: 0,
            layout_pages: 4,
            data_pages: 0,
            region_count: 0,
            run_count: 200,
            image: procmgr_snapshot::Image {
                hash: [9; 64],
                len: 1,
            },
            load_bias: 7,
            thread_count: 0,
            thread_bytes: 0,
        };
        // Entries of 32 bytes after a header of 152 straddle every page end.
        let entries: Vec<Run> = (0..200)
            .map(|i| run(0x1000 * (i + 1), 1, RW, 0x0101_0101 * (i + 1)))
            .collect();
        let bytes: Vec<[u8; 32]> = entries.iter().map(Run::to_bytes).collect();
        let parts: Vec<&[u8]> = bytes.iter().map(|b| &b[..]).collect();
        let out = written(4, &header, &parts).unwrap();
        assert_eq!(Header::decode(&out), Some(header));
        for (i, e) in entries.iter().enumerate()
        {
            assert_eq!(Run::decode(&out, 0, i), Some(*e));
        }
        // Zeros to the end of the last page.
        assert!(out[HEADER_BYTES + 200 * 32..].iter().all(|&b| b == 0));
        assert_eq!(out.len(), 4 * PAGE_BYTES);
        // One part may cover more than a page, and end on one's boundary.
        let fill = vec![5u8; 2 * PAGE_BYTES - HEADER_BYTES];
        let out = written(2, &header, &[&fill]).unwrap();
        assert!(out[HEADER_BYTES..].iter().all(|&b| b == 5));
        assert_eq!(written(2, &header, &[&fill, &[1]]), Err(WriteError::Room));
    }

    #[test]
    fn pages_lie_on_a_page_boundary_one_after_another()
    {
        let mut pages = Pages::zeroed(3).unwrap();
        assert_eq!(pages.count(), 3);
        pages.page_mut(1).fill(7);
        let all = pages.get(0, 3);
        assert_eq!(all.len(), 3 * PAGE_BYTES);
        assert!(all.as_ptr().addr().is_multiple_of(PAGE_BYTES));
        assert_eq!(all[PAGE_BYTES - 1..=PAGE_BYTES], [0, 7]);
        assert_eq!(pages.get(1, 1), [7u8; PAGE_BYTES]);
        assert!(pages.get(2, 2).is_empty() && pages.page_mut(3).is_empty());
    }

    #[test]
    fn the_copy_takes_only_listed_pages_outside_every_region()
    {
        let regions = [
            region(0x4000, 4, RegionClass::Demand, MAP_READ | MAP_WRITABLE, 0),
            region(
                0x20000,
                16,
                RegionClass::Image,
                MAP_READ | MAP_EXECUTABLE,
                0,
            ),
        ];
        let out = outside(
            &[
                listed(0x1000, 10, RW),
                listed(0x21000, 2, RX),
                listed(0x40000, 1, RW | PAGE_RUN_NO_COPY),
            ],
            &regions,
        );
        assert_eq!(
            out,
            [
                listed(0x1000, 3, RW),
                listed(0x8000, 3, RW),
                listed(0x40000, 1, RW | PAGE_RUN_NO_COPY)
            ]
        );
        assert_eq!(out.iter().map(copied_pages).sum::<u64>(), 6);
    }

    #[test]
    fn outside_the_regions_a_failed_copy_is_absent_and_device_memory_has_no_bytes()
    {
        let listing = [
            listed(0x1000, 4, RW),
            listed(0x5000, 2, RW | PAGE_RUN_NO_COPY),
        ];
        let l = layout(&listing, 0, &[0x2000, 0x3000], &Described::default(), 0);
        assert_eq!(
            l.runs,
            [
                run(0x1000, 1, RW, 1),
                run(0x2000, 2, RW | RUN_ABSENT, NONE),
                run(0x4000, 1, RW, 2),
                run(0x5000, 2, RW | PAGE_RUN_NO_COPY, NONE)
            ]
        );
        assert_eq!((l.data_pages, l.complete), (2, false));
        check(&l, &listing);
    }

    #[test]
    fn a_demand_region_with_no_entry_reads_zero_whole()
    {
        // A heap reservation of a million pages costs one run.
        let d = Described {
            regions: vec![region(
                0x10_0000,
                1 << 20,
                RegionClass::Demand,
                MAP_WRITABLE,
                0,
            )],
            ranges: vec![(0x10_0000, 1 << 20)],
            ..Described::default()
        };
        let l = regions_only(&d);
        assert_eq!(l.runs, [run(0x10_0000, 1 << 20, RW | RUN_ZERO, NONE)]);
        assert!(l.complete);
        check(&l, &[]);
    }

    #[test]
    fn a_demand_chunk_gives_its_written_pages_and_zero_for_the_unbacked()
    {
        // Chunk 0: pages 0, 1 and 3 backed and written at data 0..3; chunk 1
        // pending (on disk) over pages 16 and 17; chunk 2 lost over page 32;
        // the rest of the region no chunk reached.
        let base = 0x40_0000;
        let mut pending = placed(base + 16 * P, 16, 0b11, 0, 3);
        pending.chunk.pending = true;
        let d = Described {
            regions: vec![region(
                base,
                64,
                RegionClass::Demand,
                MAP_READ | MAP_WRITABLE,
                0,
            )],
            chunks: vec![
                placed(base, 16, 0b1011, 0b1011, 0),
                pending,
                placed(base + 32 * P, 16, 0b1, 0, 3),
            ],
            ranges: vec![(base + 48 * P, 16)],
        };
        let l = regions_only(&d);
        assert_eq!(
            l.runs,
            [
                run(base, 2, RW, 1),
                run(base + 2 * P, 1, RW | RUN_ZERO, NONE),
                run(base + 3 * P, 1, RW, 3),
                run(base + 4 * P, 12, RW | RUN_ZERO, NONE),
                run(base + 16 * P, 2, RW | RUN_ABSENT, NONE),
                run(base + 18 * P, 14, RW | RUN_ZERO, NONE),
                run(base + 32 * P, 1, RW | RUN_ABSENT, NONE),
                run(base + 33 * P, 31, RW | RUN_ZERO, NONE),
            ]
        );
        assert!(!l.complete);
        check(&l, &[]);
    }

    #[test]
    fn an_image_attachment_names_its_object_pages_and_gives_its_own_copies_bytes()
    {
        // The image attached anywhere, from object page 10: page 2 has a copy
        // of its own (a breakpoint), and no fault reached chunk 1.
        let base = 0x7000_0000;
        let d = Described {
            regions: vec![region(
                base,
                20,
                RegionClass::Image,
                MAP_READ | MAP_EXECUTABLE,
                10,
            )],
            chunks: vec![placed(base, 16, 0b100, 0b100, 0)],
            ranges: vec![(base + 16 * P, 4)],
        };
        let l = regions_only(&d);
        assert_eq!(
            l.runs,
            [
                run(base, 2, RX | RUN_IMAGE, 10),
                run(base + 2 * P, 1, RX, 1),
                run(base + 3 * P, 17, RX | RUN_IMAGE, 13),
            ]
        );
        assert_eq!((l.data_pages, l.complete), (1, true));
        assert!(!l.runs[0].has_bytes());
        check(&l, &[]);
    }

    #[test]
    fn a_zero_attachment_reads_zero_but_its_written_pages()
    {
        let base = 0x9000_0000;
        let mut r = region(base, 16, RegionClass::Zero, MAP_READ | MAP_WRITABLE, 0);
        r.flags = REGION_PRIVATE;
        let d = Described {
            regions: vec![r],
            chunks: vec![placed(
                base,
                16,
                0b1000_0000_0000_0000,
                0b1000_0000_0000_0000,
                0,
            )],
            ..Described::default()
        };
        let l = regions_only(&d);
        assert_eq!(
            l.runs,
            [
                run(base, 15, RW | RUN_ZERO, NONE),
                run(base + 15 * P, 1, RW, 1)
            ]
        );
        assert_eq!(
            l.regions[0].flags,
            (MAP_READ | MAP_WRITABLE)
                | (procmgr_snapshot::REGION_ZERO << REGION_CLASS_SHIFT)
                | procmgr_snapshot::REGION_PRIVATE
        );
        check(&l, &[]);
    }

    #[test]
    fn another_objects_attachment_takes_every_page_as_bytes_or_absent()
    {
        // Chunk 0 written whole; a range memmgr should not give such a region
        // is absent, as is a page of a chunk it did not write.
        let base = 0xa000_0000;
        let d = Described {
            regions: vec![region(base, 40, RegionClass::Object, MAP_READ, 3)],
            chunks: vec![
                placed(base, 16, 0, 0xFFFF, 0),
                placed(base + 32 * P, 8, 0, 0b0111_1111, 16),
            ],
            ranges: vec![(base + 16 * P, 16)],
        };
        let l = regions_only(&d);
        assert_eq!(
            l.runs,
            [
                run(base, 16, PAGE_RUN_READ, 1),
                run(base + 16 * P, 16, PAGE_RUN_READ | RUN_ABSENT, NONE),
                run(base + 32 * P, 7, PAGE_RUN_READ, 17),
                run(base + 39 * P, 1, PAGE_RUN_READ | RUN_ABSENT, NONE),
            ]
        );
        check(&l, &[]);
    }

    #[test]
    fn a_region_of_an_unknown_class_is_absent_over_its_extent()
    {
        // Whatever memmgr says of its pages: the class decides nothing here
        // can be read.
        let base = 0xb000_0000;
        let d = Described {
            regions: vec![region(base, 32, RegionClass::Unknown(9), MAP_READ, 0)],
            chunks: vec![placed(base, 16, 0b1, 0b1, 0)],
            ranges: vec![(base + 16 * P, 16)],
        };
        let l = regions_only(&d);
        assert_eq!(l.runs, [run(base, 32, PAGE_RUN_READ | RUN_ABSENT, NONE)]);
        assert!(!l.complete);
        assert_eq!(l.regions[0].class(), 9);
        check(&l, &[]);
    }

    #[test]
    fn a_page_of_a_region_memmgr_described_no_form_of_is_absent()
    {
        // Pages 0 to 15 and 32 to 35 of the region named by nothing.
        let base = 0xc000_0000;
        let d = Described {
            regions: vec![region(base, 36, RegionClass::Demand, MAP_WRITABLE, 0)],
            ranges: vec![(base + 16 * P, 16)],
            ..Described::default()
        };
        let l = regions_only(&d);
        assert_eq!(
            l.runs,
            [
                run(base, 16, RW | RUN_ABSENT, NONE),
                run(base + 16 * P, 16, RW | RUN_ZERO, NONE),
                run(base + 32 * P, 4, RW | RUN_ABSENT, NONE),
            ]
        );
        assert!(!l.complete);
        check(&l, &[]);
    }

    #[test]
    fn runs_of_adjacent_regions_do_not_join()
    {
        let d = Described {
            regions: vec![
                region(0x10000, 16, RegionClass::Demand, MAP_WRITABLE, 0),
                region(0x20000, 16, RegionClass::Demand, MAP_WRITABLE, 0),
            ],
            ranges: vec![(0x10000, 16), (0x20000, 16)],
            ..Described::default()
        };
        let l = regions_only(&d);
        assert_eq!(
            l.runs,
            [
                run(0x10000, 16, RW | RUN_ZERO, NONE),
                run(0x20000, 16, RW | RUN_ZERO, NONE)
            ]
        );
        assert_eq!(l.regions.len(), 2);
        check(&l, &[]);
    }

    #[test]
    fn the_copy_follows_the_chunks_data_pages()
    {
        // memmgr wrote three pages; the copy of the two listed pages outside
        // the region starts at data page 3.
        let d = Described {
            regions: vec![region(0x10000, 16, RegionClass::Demand, MAP_WRITABLE, 0)],
            chunks: vec![placed(0x10000, 16, 0b111, 0b111, 0)],
            ..Described::default()
        };
        let listing = [listed(0x1000, 2, RW), listed(0x10000, 3, RW)];
        let out = outside(&listing, &d.regions);
        let l = layout(&out, 3, &[], &d, 0);
        assert_eq!(
            l.runs,
            [
                run(0x1000, 2, RW, 4),
                run(0x10000, 3, RW, 1),
                run(0x13000, 13, RW | RUN_ZERO, NONE)
            ]
        );
        assert_eq!((l.layout_pages, l.data_pages), (1, 5));
        check(&l, &listing);
    }

    #[test]
    fn a_layout_past_one_page_places_the_data_after_every_layout_page()
    {
        // 125 runs, alternating protection, need a second layout page.
        let runs: Vec<PageRun> = (0..125u64)
            .map(|i| {
                listed(
                    0x1000 + i * P,
                    1,
                    if i % 2 == 0 { RW } else { PAGE_RUN_READ },
                )
            })
            .collect();
        let l = layout(&runs, 0, &[], &Described::default(), 0);
        assert_eq!(l.layout_pages, 2);
        assert_eq!(l.runs.first().map(|r| r.object_page), Some(2));
        assert_eq!(l.runs.last().map(|r| r.object_page), Some(126));
    }

    #[test]
    fn thread_records_take_layout_pages_before_the_data()
    {
        // One run and the header leave a page's rest for the records; one
        // byte more takes a second layout page, and moves the run's bytes.
        let listing = [listed(0x1000, 2, RW)];
        let room = P - (procmgr_snapshot::HEADER_BYTES + procmgr_snapshot::ENTRY_BYTES) as u64;
        let l = layout(&listing, 0, &[], &Described::default(), room);
        assert_eq!((l.layout_pages, l.runs[0].object_page), (1, 1));
        let l = layout(&listing, 0, &[], &Described::default(), room + 1);
        assert_eq!((l.layout_pages, l.runs[0].object_page), (2, 2));
        assert_eq!(l.data_pages, 2);
    }

    /// A small linear congruential generator, so the mixes repeat.
    struct Lcg(u64);

    impl Lcg
    {
        fn next(&mut self, below: u64) -> u64
        {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) % below
        }
    }

    #[test]
    fn generated_mixes_keep_the_layout_invariant()
    {
        let classes = [
            RegionClass::Demand,
            RegionClass::Image,
            RegionClass::Zero,
            RegionClass::Object,
            RegionClass::Unknown(12),
        ];
        let mut rng = Lcg(0x5eed);
        for _ in 0..500
        {
            let mut d = Described::default();
            let mut listing = Vec::new();
            let (mut va, mut data) = (0x10_0000u64, 0u64);
            for _ in 0..rng.next(6)
            {
                // Listed pages between regions, then a region of up to four
                // chunks, its last short, each chunk described one way or
                // left out.
                let gap = rng.next(4);
                if gap > 0
                {
                    listing.push(listed(va, gap, RW));
                }
                va += (gap + rng.next(3)) * P;
                let pages = 1 + rng.next(64);
                let class = classes[usize::try_from(rng.next(5)).unwrap()];
                d.regions.push(region(
                    va,
                    pages,
                    class,
                    MAP_READ | MAP_WRITABLE,
                    rng.next(100),
                ));
                let mut at = 0;
                while at < pages
                {
                    let n = (pages - at).min(16);
                    let mask = if n == 16 { 0xFFFF } else { (1u16 << n) - 1 };
                    match rng.next(4)
                    {
                        0 => d.ranges.push((va + at * P, n)),
                        1 =>
                        {}
                        _ =>
                        {
                            let backed = u16::try_from(rng.next(1 << 16)).unwrap() & mask;
                            let written = u16::try_from(rng.next(1 << 16)).unwrap() & mask;
                            let mut p = placed(va + at * P, n, backed, written, data);
                            p.chunk.pending = rng.next(2) == 0;
                            data += u64::from(written.count_ones());
                            d.chunks.push(p);
                        }
                    }
                    if rng.next(3) == 0
                    {
                        listing.push(listed(va + at * P, 1, RW));
                    }
                    at += n;
                }
                va += pages * P;
            }
            let out = outside(&listing, &d.regions);
            let failed: Vec<u64> = out
                .iter()
                .filter(|_| rng.next(4) == 0)
                .map(|r| r.va)
                .collect();
            let l = layout(&out, data, &failed, &d, 0);
            check(&l, &listing);
            let copied = out.iter().map(copied_pages).sum::<u64>() - failed.len() as u64;
            assert_eq!(l.data_pages, data + copied);
        }
    }
}
