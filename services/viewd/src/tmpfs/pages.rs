// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/tmpfs/pages.rs

//! The pages the tmpfs trees and the session index are kept in, each a
//! one-page grant charged to a node of the session through a charge-only
//! handle (`REQUEST_CHARGE_NODE`, `fs_session::charged::request_page`), and
//! the trees themselves (services/viewd/docs/tmpfs.md § Charging).
//!
//! A [`Pages`] maps its grants into a window of viewd's address space. A
//! record or index page keeps its grant in its first two words
//! (`fs_session::paged::PageSource`); a data page is a whole page, and the
//! tree keeps its grant beside its number (`viewd_tmpfs::DataPage`). A
//! socket's or a FIFO's object (`viewd_tmpfs::Object`) holds the grants of
//! its pages and the caps of its kernel objects ([`super::rendezvous`]):
//! the page its objects are retyped from, never mapped, and a FIFO's ring
//! page, mapped here and in each end that maps it. Every grant holds a
//! capability slot of viewd's `CSpace` while it is held, so a page is taken
//! only once the `CSpace` holds its headroom ([`CSPACE_LOW_WATER`]), topped
//! up from viewd's own node.

use std::os::seraph::{CSpaceHeadroom, startup_info};

use fs_session::charged::{Grant, PageWindow, release_page, request_page};
use fs_session::page::{Page, PageStore};
use fs_session::paged::{PageSource, SOURCE_WORDS};
use shmem::SpscHeader;
use viewd_tmpfs::{Bounds, DataPage, Error, Kind, NodeRef, Object, Source, Tree};

use super::rendezvous::{FifoObject, RING_CAPACITY, SocketObject};

/// General capability slots below which viewd tops its `CSpace` up before
/// it takes a page: a request's pages (a write of a page's worth takes a data
/// page and up to three index pages, and a create a record page), a session's
/// or an open's slots, the namespace threads' forwards, and the apps
/// thread's leaf page or read page and the caps it hands over.
const CSPACE_LOW_WATER: u64 = 64;

/// Headroom a top-up funds: four times the mark, so a top-up comes about
/// once per 192 pages taken.
const CSPACE_TOPUP_SLOTS: u64 = 4 * CSPACE_LOW_WATER;

/// viewd's `CSpace` headroom, which the tmpfs thread and the apps thread
/// hold, one topping it up at a time.
static HEADROOM: CSpaceHeadroom = CSpaceHeadroom::new(CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS);

/// Hold viewd's `CSpace` above [`CSPACE_LOW_WATER`]; `false` when it was
/// short and its top-up was refused. A run of refused top-ups is logged once.
pub(crate) fn hold_headroom() -> bool
{
    let held = HEADROOM.hold(startup_info().self_cspace);
    if HEADROOM.failure_to_report()
    {
        std::os::seraph::log!(warn: "tmpfs: CSpace headroom top-up failed");
    }
    held
}

/// The session scratch, `/temp`.
pub(crate) const TEMP: u8 = 1;
/// The rendezvous tree, `/runtime`.
pub(crate) const RUNTIME: u8 = 2;
/// The leader's job scratch, `/scratch`.
pub(crate) const SCRATCH: u8 = 3;
/// The owner storage of a session that keeps it in memory.
pub(crate) const OWNER: u8 = 4;
/// The first id of the job trees, a job's `/scratch` each: one id for each
/// job the view service holds at once, reused by later jobs.
pub(crate) const JOB_TREE_BASE: u8 = 5;

/// The job trees' ids: one for each job the view service holds, one for a
/// `JOB_BADGE` whose job is not yet held, which makes its tree first, and
/// one for a job whose record is freed and whose tree is not yet ended: the
/// request thread serves one `JOB_BADGE` at a time, and the drain thread
/// frees one job at a time (`crate::launch`).
const JOB_TREES: usize = crate::launch::JOBS_MAX + 2;

/// A job's `/scratch`: its tree's id, and how many trees of that id came
/// before it, so a name of an ended job's tree never reaches a later job's
/// tree of the id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct JobScratch
{
    tree: u8,
    epoch: u32,
}

const _: () = assert!(JOB_TREE_BASE as usize + JOB_TREES <= 1 << 8);

/// Nodes one tree holds at most, its root and its held copies included
/// (docs/limits.md).
pub(crate) const TREE_NODES: u32 = 4096;

/// Pages the leader's `/scratch` and each job's hold at most, 16 MiB
/// (docs/limits.md); the node each is charged to bounds it too.
pub(crate) const SCRATCH_PAGES: u32 = 4096;

/// The bounds of tree `id`: the trees charged to the session-scratch node
/// are bounded in pages by that node's max alone.
const fn bounds(id: u8) -> Bounds
{
    Bounds {
        nodes: TREE_NODES,
        pages: if id == SCRATCH || id >= JOB_TREE_BASE
        {
            SCRATCH_PAGES
        }
        else
        {
            u32::MAX
        },
    }
}

/// The generation [`Pages::firsts`] keeps for a spent slot.
const SPENT: u16 = u16::MAX;

/// Pages charged to the node of a charge-only handle, mapped into a window
/// of viewd's address space.
pub(crate) struct Pages
{
    window: PageWindow,
    /// The charge-only handle of the node the pages are charged to.
    handle: u64,
    /// The `fs_errors` code a take answers when the window is full.
    full: u64,
    /// The cap a socket's or a FIFO's kernel objects are created beneath:
    /// viewd's copy of the tmpfs endpoint, which sessiond derives from its
    /// original, so the revoke of that original at the session's end frees
    /// them and every cap handed out on them. `None` for pages that hold no
    /// tree, which make no such object.
    anchor: Option<u64>,
    /// The `fs_errors` code of the last take refused since
    /// [`Self::take_refusal`] last read it.
    refusal: Option<u64>,
    /// The ring pages of removed or renewed FIFOs that an end still mapped
    /// when they were given back: held, and charged, until no address space
    /// maps them, so an end cannot keep a page charged to no node.
    draining: Vec<Grant>,
    /// The generation each slot of the next tree kept in these pages takes
    /// first, by slot, [`SPENT`] for a slot it never takes: what the
    /// ended trees of a job tree's id left ([`viewd_tmpfs::Tree::end`]).
    /// Empty for every other tree, whose slots start at 0.
    firsts: Vec<u16>,
}

impl Pages
{
    /// Pages charged through `handle`, mapped into `window`; a take past
    /// the window is refused `full`. They make no socket or FIFO until
    /// [`Self::anchored`] names the cap to create them beneath.
    pub(crate) const fn new(window: PageWindow, handle: u64, full: u64) -> Self
    {
        Self {
            window,
            handle,
            full,
            anchor: None,
            refusal: None,
            draining: Vec::new(),
            firsts: Vec::new(),
        }
    }

    /// The `fs_errors` code that refused the last take since this was last
    /// called, as `request_page` or the window's map answered it, the
    /// store's `full` code when the window is full, or `TOO_MANY_OPEN` when
    /// the `CSpace` could not hold the grant; `None`
    /// when none was refused. Clears it.
    pub(crate) fn take_refusal(&mut self) -> Option<u64>
    {
        self.refusal.take()
    }

    /// These pages, their sockets' and FIFOs' kernel objects created beneath
    /// `anchor`.
    pub(crate) const fn anchored(mut self, anchor: u64) -> Self
    {
        self.anchor = Some(anchor);
        self
    }

    /// The cap to create a socket's or a FIFO's kernel objects beneath;
    /// `None`, the take refused `IO_ERROR`, for pages that name none, so no
    /// such object is ever made a derivation root.
    fn anchor(&mut self) -> Option<u64>
    {
        if self.anchor.is_none()
        {
            self.refusal = Some(ipc::fs_errors::IO_ERROR);
        }
        self.anchor
    }

    /// A page granted and mapped: its grant and its number in the window.
    fn grant(&mut self) -> Option<(Grant, u32)>
    {
        if !hold_headroom()
        {
            self.refusal = Some(ipc::fs_errors::TOO_MANY_OPEN);
            return None;
        }
        // SAFETY: the IPC buffer is the calling thread's registered one, and
        // no other call of this thread uses it meanwhile: pages are taken by
        // `INIT`'s thread before the tmpfs thread starts, by the tmpfs thread
        // after, and by the request thread for a `JOB_BADGE` it has read,
        // each with the trees locked, and each request read before the take
        // and its reply written after.
        let grant = match unsafe { request_page(self.handle, std::os::seraph::current_ipc_buf()) }
        {
            Ok(grant) => grant,
            Err(code) =>
            {
                self.refusal = Some(code);
                return None;
            }
        };
        match self.window.map(grant.cap)
        {
            Ok(no) => Some((grant, no)),
            Err(code) =>
            {
                release_page(grant);
                self.refusal = Some(
                    if code == ipc::fs_errors::TOO_MANY_OPEN
                    {
                        self.full
                    }
                    else
                    {
                        code
                    },
                );
                None
            }
        }
    }

    /// A page granted and not mapped, for kernel objects to be retyped from.
    fn grant_unmapped(&mut self) -> Option<Grant>
    {
        if !hold_headroom()
        {
            self.refusal = Some(ipc::fs_errors::TOO_MANY_OPEN);
            return None;
        }
        // SAFETY: as in `Self::grant`.
        match unsafe { request_page(self.handle, std::os::seraph::current_ipc_buf()) }
        {
            Ok(grant) => Some(grant),
            Err(code) =>
            {
                self.refusal = Some(code);
                None
            }
        }
    }

    /// Record the refusal of a retype that failed with the syscall error
    /// `e`.
    fn refuse_retype(&mut self, e: i64)
    {
        self.refusal = Some(
            if e == syscall_abi::SyscallError::OutOfMemory as i64
            {
                ipc::fs_errors::OUT_OF_MEMORY
            }
            else
            {
                ipc::fs_errors::IO_ERROR
            },
        );
    }

    /// A socket's object: its page and the endpoint retyped from it, beneath
    /// the anchor.
    fn make_socket(&mut self) -> Option<Object>
    {
        let anchor = self.anchor()?;
        let page = self.grant_unmapped()?;
        match syscall::cap_create_endpoint_anchored(page.cap, anchor)
        {
            Ok(endpoint) => Some(
                SocketObject {
                    page,
                    endpoint,
                    connections: 0,
                }
                .object(),
            ),
            Err(e) =>
            {
                release_page(page);
                self.refuse_retype(e);
                None
            }
        }
    }

    /// A FIFO's object: its page, the data and space notifications retyped
    /// from it beneath the anchor, and its ring page, mapped, with the ring's
    /// header written.
    fn make_fifo(&mut self) -> Option<Object>
    {
        self.sweep_rings();
        let anchor = self.anchor()?;
        let page = self.grant_unmapped()?;
        let made = syscall::cap_create_notification_anchored(page.cap, anchor).and_then(|data| {
            syscall::cap_create_notification_anchored(page.cap, anchor)
                .inspect_err(|_| {
                    let _ = syscall::cap_delete(data);
                })
                .map(|space| (data, space))
        });
        let (data, space) = match made
        {
            Ok(made) => made,
            Err(e) =>
            {
                release_page(page);
                self.refuse_retype(e);
                return None;
            }
        };
        let ring = self.grant().and_then(|(ring, ring_no)| {
            let va = self.window.address(ring_no);
            if va.is_none()
            {
                self.release(ring_no, ring);
            }
            va.map(|va| (ring, ring_no, va))
        });
        let Some((ring, ring_no, va)) = ring
        else
        {
            let _ = syscall::cap_delete(data);
            let _ = syscall::cap_delete(space);
            release_page(page);
            return None;
        };
        // SAFETY: `va` is the page-aligned VA of a page just mapped writable
        // in the window, aligned for the header, and no other address space
        // maps it yet, since no cap of it has been handed out: this is the
        // header's only writer.
        unsafe { SpscHeader::init(va as *mut SpscHeader, RING_CAPACITY) };
        Some(
            FifoObject {
                page,
                data,
                space,
                ring,
                ring_no,
            }
            .object(),
        )
    }

    /// Whether the ring of `fifo` is closed: an end of its pipe set the
    /// header's `closed` flag.
    pub(crate) fn ring_closed(&self, fifo: &FifoObject) -> bool
    {
        let Some(va) = self.window.address(fifo.ring_no)
        else
        {
            return false;
        };
        // SAFETY: `va` is the page-aligned VA of the ring page, mapped while
        // the FIFO holds it; the header's fields are atomics, so a shared
        // reference admits the ends' concurrent stores, and the flag read is
        // only compared with 0.
        let header = unsafe { &*(va as *const SpscHeader) };
        header.is_closed()
    }

    /// Revoke every cap derived from `cap` and delete it; a revoke the
    /// kernel refuses leaves the derived caps live, logged.
    fn end_object(cap: u64)
    {
        if syscall::cap_revoke_all(cap).is_err()
        {
            std::os::seraph::log!(warn: "tmpfs: a rendezvous cap was not revoked");
        }
        let _ = syscall::cap_delete(cap);
    }

    /// Give back the objects of a socket or a FIFO: every cap handed out on
    /// them revoked, the objects deleted, their page given back, and a FIFO's
    /// ring page unmapped and given back once no end maps it.
    fn end_rendezvous(&mut self, kind: Kind, object: Object)
    {
        match kind
        {
            Kind::Socket =>
            {
                let socket = SocketObject::of(object);
                Self::end_object(socket.endpoint);
                release_page(socket.page);
            }
            Kind::Fifo =>
            {
                let fifo = FifoObject::of(object);
                Self::end_object(fifo.data);
                Self::end_object(fifo.space);
                if syscall::cap_revoke_all(fifo.ring.cap).is_err()
                {
                    std::os::seraph::log!(warn: "tmpfs: a ring page's caps were not revoked");
                }
                release_page(fifo.page);
                if self.window.unmap(fifo.ring_no)
                {
                    self.drain(fifo.ring);
                }
                else
                {
                    std::os::seraph::log!(warn: "tmpfs: a page could not be unmapped; it stays held");
                }
            }
            Kind::Dir | Kind::File =>
            {}
        }
        self.sweep_rings();
    }

    /// Give `ring`, unmapped here, back once no address space maps it; held
    /// on [`Self::draining`] until then.
    fn drain(&mut self, ring: Grant)
    {
        if !Self::still_mapped(ring)
        {
            release_page(ring);
            return;
        }
        if self.draining.try_reserve(1).is_ok()
        {
            self.draining.push(ring);
        }
        else
        {
            std::os::seraph::log!(warn: "tmpfs: a mapped ring page stays held");
        }
    }

    /// Whether an address space maps the page of `grant`; a query the kernel
    /// refuses reads as mapped.
    fn still_mapped(grant: Grant) -> bool
    {
        !syscall::cap_info_memory_mappings(grant.cap, 0, 1).is_ok_and(|n| n == 0)
    }

    /// Give back each draining ring page no address space maps any more.
    fn sweep_rings(&mut self)
    {
        self.draining.retain(|&ring| {
            if Self::still_mapped(ring)
            {
                return true;
            }
            release_page(ring);
            false
        });
    }

    /// Unmap page `no` and give `grant` back; a page that will not unmap
    /// stays mapped, and charged, until viewd ends.
    fn release(&mut self, no: u32, grant: Grant)
    {
        if self.window.unmap(no)
        {
            release_page(grant);
        }
        else
        {
            std::os::seraph::log!(warn: "tmpfs: a page could not be unmapped; it stays held");
        }
    }
}

const _: () = assert!(SOURCE_WORDS >= 2);

impl PageStore for Pages
{
    fn page(&self, no: u32) -> Option<&Page>
    {
        self.window.page(no)
    }

    fn page_mut(&mut self, no: u32) -> Option<&mut Page>
    {
        self.window.page_mut(no)
    }
}

impl PageSource for Pages
{
    fn take(&mut self) -> Option<u32>
    {
        let (grant, no) = self.grant()?;
        // A grant is zeroed (memmgr's `zero_grant`): every word past the
        // grant's own is zero.
        if let Some(page) = self.window.page_mut(no)
        {
            let [cap, region_id] = grant.words();
            page.0[0] = cap;
            page.0[1] = region_id;
        }
        Some(no)
    }

    fn give(&mut self, no: u32)
    {
        let Some(grant) = self
            .window
            .page(no)
            .map(|p| Grant::from_words([p.0[0], p.0[1]]))
        else
        {
            return;
        };
        self.release(no, grant);
    }
}

impl Source for Pages
{
    fn take_data(&mut self) -> Option<DataPage>
    {
        let (grant, no) = self.grant()?;
        Some(DataPage {
            no,
            words: grant.words(),
        })
    }

    fn give_data(&mut self, page: DataPage)
    {
        self.release(page.no, Grant::from_words(page.words));
    }

    fn take_object(&mut self, kind: Kind) -> Option<Object>
    {
        match kind
        {
            Kind::Socket => self.make_socket(),
            Kind::Fifo => self.make_fifo(),
            Kind::Dir | Kind::File => None,
        }
    }

    fn give_object(&mut self, kind: Kind, object: Object)
    {
        self.end_rendezvous(kind, object);
    }

    fn first_generation(&self, slot: u16) -> Option<u16>
    {
        match self.firsts.get(usize::from(slot))
        {
            None => Some(0),
            Some(&SPENT) => None,
            Some(&first) => Some(first),
        }
    }
}

/// End `tree`, kept in `pages`: its pages and objects given back, and the
/// generation each of its slots' next node would take kept in `pages` for
/// the next tree of its id, the generation before [`SPENT`] kept as spent.
/// `false` when that could not be kept, the id then no longer safe to reuse.
fn end_tree(tree: &mut Tree, pages: &mut Pages) -> bool
{
    let mut firsts = core::mem::take(&mut pages.firsts);
    let mut kept = true;
    tree.end(pages, |slot, next| {
        let slot = usize::from(slot);
        if slot >= firsts.len()
        {
            let more = slot.saturating_add(1).saturating_sub(firsts.len());
            if firsts.try_reserve(more).is_err()
            {
                kept = false;
                return;
            }
            firsts.resize(slot.saturating_add(1), 0);
        }
        if let Some(first) = firsts.get_mut(slot)
        {
            *first = next.filter(|&g| g != SPENT).unwrap_or(SPENT);
        }
    });
    pages.firsts = firsts;
    kept
}

/// The `fs_errors` code a tree's refusal `e` answers, `src` being the
/// pages it is kept in: the source's own for a page it refused.
fn refusal_code(e: Error, src: Option<&mut Pages>) -> u64
{
    match e
    {
        Error::Stale | Error::NotDir => ipc::fs_errors::INVALID_BADGE,
        Error::NotFound => ipc::fs_errors::NOT_FOUND,
        Error::Exists => ipc::fs_errors::EXISTS,
        Error::IsDir => ipc::fs_errors::IS_A_DIRECTORY,
        Error::NotEmpty => ipc::fs_errors::NOT_EMPTY,
        Error::InvalidName | Error::WrongKind => ipc::fs_errors::INVALID_ARGUMENT,
        Error::TooManyNodes | Error::NoSpace => ipc::fs_errors::NO_SPACE,
        Error::Refused => src
            .and_then(Pages::take_refusal)
            .unwrap_or(ipc::fs_errors::OUT_OF_MEMORY),
    }
}

/// One job tree id: the pages its trees are kept in, and the tree of the
/// job that holds it.
struct JobTree
{
    /// The pages, once a job took the id: its window, reserved then and kept
    /// for viewd's life, and the charge-only handle of the node of the job
    /// that holds it.
    pages: Option<Pages>,
    /// The `/scratch` of the job that holds the id, while one does.
    tree: Option<Tree>,
    /// Whether no job takes the id again: every slot of it is spent, or what
    /// an ended tree of it left could not be kept.
    spent: bool,
    /// The trees of the id made so far.
    epoch: u32,
}

impl JobTree
{
    const fn new() -> Self
    {
        Self {
            pages: None,
            tree: None,
            spent: false,
            epoch: 0,
        }
    }

    /// The tree of `scratch`, while its job holds it.
    fn of(&self, scratch: JobScratch) -> Option<&Tree>
    {
        self.tree.as_ref().filter(|_| self.epoch == scratch.epoch)
    }
}

/// Where a session keeps its owner storage.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerStorage
{
    /// On disk, under the owner root vfsd mints: no owner tree.
    OnDisk,
    /// In memory, in the owner tree (`viewd_labels::VIEW_OWNER_IN_MEMORY`).
    InMemory,
}

/// The trees of the session's in-memory storage and the pages they are kept
/// in: the leader's `/scratch` charged to the jobs node, each job's
/// `/scratch` to the job's node through the handle its `JOB_BADGE` handed
/// over, every other tree to the session-scratch node.
pub(crate) struct Trees
{
    /// The trees, by id less one; `None` for the owner tree of a session
    /// that keeps its owner storage on disk.
    held: [Option<Tree>; 4],
    /// Pages charged to the session-scratch node.
    scratch: Pages,
    /// Pages charged to the jobs node.
    jobs: Pages,
    /// The jobs' trees, by id less [`JOB_TREE_BASE`]: [`JOB_TREES`] of them.
    per_job: Vec<JobTree>,
}

impl Trees
{
    /// The trees, each with its root made, over `scratch` and `jobs`; the
    /// owner tree only when the owner storage is kept in memory, with its
    /// `files` directory made. The
    /// `fs_errors` code of the first refusal otherwise; the pages taken stay
    /// charged until viewd ends, which the refused `INIT` brings.
    pub(crate) fn new(scratch: Pages, jobs: Pages, owner: OwnerStorage) -> Result<Self, u64>
    {
        let mut trees = Self {
            held: [None, None, None, None],
            scratch,
            jobs,
            per_job: (0..JOB_TREES).map(|_| JobTree::new()).collect(),
        };
        for id in [TEMP, RUNTIME, SCRATCH, OWNER]
        {
            if id == OWNER && owner == OwnerStorage::OnDisk
            {
                continue;
            }
            let mut tree = Tree::new(id, bounds(id));
            let src = trees.fixed_pages(id);
            let made = tree.init(src).and_then(|root| {
                if id == OWNER
                {
                    tree.create(src, root, crate::tree::FILES_PATH, viewd_tmpfs::Kind::Dir)?;
                }
                Ok(())
            });
            if let Some(slot) = trees.held.get_mut(usize::from(id.wrapping_sub(1)))
            {
                *slot = Some(tree);
            }
            if let Err(e) = made
            {
                return Err(trees.code(id, e));
            }
        }
        Ok(trees)
    }

    /// The pages tree `id` is charged to; `None` for a job tree's id no job
    /// took yet.
    fn pages_of(&mut self, id: u8) -> Option<&mut Pages>
    {
        match id.checked_sub(JOB_TREE_BASE)
        {
            Some(index) => self.per_job.get_mut(usize::from(index))?.pages.as_mut(),
            None => Some(self.fixed_pages(id)),
        }
    }

    /// The pages tree `id`, not a job tree, is charged to.
    const fn fixed_pages(&mut self, id: u8) -> &mut Pages
    {
        if id == SCRATCH
        {
            &mut self.jobs
        }
        else
        {
            &mut self.scratch
        }
    }

    /// Tree `id` and its pages; `None` for an id that names no tree held.
    pub(crate) fn tree(&mut self, id: u8) -> Option<(&mut Tree, &mut Pages)>
    {
        if let Some(index) = id.checked_sub(JOB_TREE_BASE)
        {
            let JobTree { pages, tree, .. } = self.per_job.get_mut(usize::from(index))?;
            return Some((tree.as_mut()?, pages.as_mut()?));
        }
        let Self {
            held,
            scratch,
            jobs,
            ..
        } = self;
        let tree = held.get_mut(usize::from(id.checked_sub(1)?))?.as_mut()?;
        Some((tree, if id == SCRATCH { jobs } else { scratch }))
    }

    /// The root of tree `id`, when it is held.
    pub(crate) fn root(&self, id: u8) -> Option<NodeRef>
    {
        let tree = match id.checked_sub(JOB_TREE_BASE)
        {
            Some(index) => self.per_job.get(usize::from(index))?.tree.as_ref()?,
            None => self.held.get(usize::from(id.checked_sub(1)?))?.as_ref()?,
        };
        Some(tree.root())
    }

    /// Make the `/scratch` of a new job, charged through `handle`, the
    /// charge-only handle of the job's node, on a job tree id no job holds,
    /// its sockets' and FIFOs' objects made beneath `anchor`. On a refusal, `None` when no id is free and the `fs_errors` code
    /// otherwise; the pages taken are given back, and the handle is the
    /// caller's.
    pub(crate) fn start_job(&mut self, handle: u64, anchor: u64)
    -> Result<JobScratch, Option<u64>>
    {
        for (id, job) in (JOB_TREE_BASE..).zip(self.per_job.iter_mut())
        {
            if job.spent || job.tree.is_some()
            {
                continue;
            }
            let pages = job.pages.get_or_insert_with(|| {
                let aspace = startup_info().self_aspace;
                let window = PageWindow::reserve(u64::from(SCRATCH_PAGES), aspace);
                Pages::new(window, handle, ipc::fs_errors::NO_SPACE).anchored(anchor)
            });
            pages.handle = handle;
            pages.sweep_rings();
            let mut tree = Tree::new(id, bounds(id));
            match tree.init(pages)
            {
                Ok(_) =>
                {
                    job.tree = Some(tree);
                    job.epoch = job.epoch.wrapping_add(1);
                    return Ok(JobScratch {
                        tree: id,
                        epoch: job.epoch,
                    });
                }
                Err(e) =>
                {
                    let code = refusal_code(e, Some(&mut *pages));
                    if !end_tree(&mut tree, pages) || e == Error::TooManyNodes
                    {
                        job.spent = true;
                    }
                    if e != Error::TooManyNodes
                    {
                        return Err(Some(code));
                    }
                }
            }
        }
        Err(None)
    }

    /// The root of the job's `/scratch` `scratch`, while the job holds it.
    pub(crate) fn job_root(&self, scratch: JobScratch) -> Option<NodeRef>
    {
        let index = usize::from(scratch.tree.checked_sub(JOB_TREE_BASE)?);
        Some(self.per_job.get(index)?.of(scratch)?.root())
    }

    /// End the job's `/scratch` `scratch`: every page and object of its
    /// tree given back, and its id free for a later job, whose tree names no
    /// node of this one. The charge-only handle the tree was charged through,
    /// for the caller to delete; `None` when the job no longer holds it.
    pub(crate) fn end_job(&mut self, scratch: JobScratch) -> Option<u64>
    {
        let index = usize::from(scratch.tree.checked_sub(JOB_TREE_BASE)?);
        let job = self.per_job.get_mut(index)?;
        job.of(scratch)?;
        let mut tree = job.tree.take()?;
        let pages = job.pages.as_mut()?;
        if !end_tree(&mut tree, pages)
        {
            job.spent = true;
        }
        Some(core::mem::take(&mut pages.handle))
    }

    /// Run `op` on tree `id` and its pages: its value, or the `fs_errors`
    /// code of its refusal; `INVALID_BADGE` when `id` names no tree held.
    pub(crate) fn apply<T>(
        &mut self,
        id: u8,
        op: impl FnOnce(&mut Tree, &mut Pages) -> Result<T, viewd_tmpfs::Error>,
    ) -> Result<T, u64>
    {
        let done = match self.tree(id)
        {
            Some((tree, src)) => op(tree, src),
            None => Err(viewd_tmpfs::Error::Stale),
        };
        done.map_err(|e| self.code(id, e))
    }

    /// The `fs_errors` code tree `id`'s refusal `e` answers: the source's
    /// own for a page it refused.
    pub(crate) fn code(&mut self, id: u8, e: Error) -> u64
    {
        refusal_code(e, self.pages_of(id))
    }

    /// Give back the page and the slot of the hold `hold`, packed as a node
    /// id names; nothing when it names no live hold.
    pub(crate) fn release_hold(&mut self, hold: u64)
    {
        let Some(hold) = NodeRef::unpack(hold)
        else
        {
            return;
        };
        if let Some((tree, src)) = self.tree(hold.tree)
        {
            tree.release_hold(src, hold);
        }
    }
}
