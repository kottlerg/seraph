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
//! tree keeps its grant beside its number (`viewd_tmpfs::DataPage`). Every
//! grant holds a capability slot of viewd's `CSpace` while it is held, so a
//! page is taken only once the `CSpace` holds its headroom
//! ([`CSPACE_LOW_WATER`]), topped up from viewd's own node.

use std::os::seraph::{CSpaceHeadroom, startup_info};

use fs_session::charged::{Grant, PageWindow, release_page, request_page};
use fs_session::page::{Page, PageStore};
use fs_session::paged::{PageSource, SOURCE_WORDS};
use viewd_tmpfs::{Bounds, DataPage, NodeRef, Source, Tree};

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

/// Nodes one tree holds at most, its root and its held copies included
/// (docs/limits.md).
pub(crate) const TREE_NODES: u32 = 4096;

/// Pages the leader's `/scratch` holds at most, 16 MiB (docs/limits.md); the
/// jobs node it is charged to bounds it too.
pub(crate) const SCRATCH_PAGES: u32 = 4096;

/// The bounds of tree `id`: the trees charged to the session-scratch node
/// are bounded in pages by that node's max alone.
const fn bounds(id: u8) -> Bounds
{
    Bounds {
        nodes: TREE_NODES,
        pages: if id == SCRATCH
        {
            SCRATCH_PAGES
        }
        else
        {
            u32::MAX
        },
    }
}

/// Pages charged to the node of a charge-only handle, mapped into a window
/// of viewd's address space.
pub(crate) struct Pages
{
    window: PageWindow,
    /// The charge-only handle of the node the pages are charged to.
    handle: u64,
    /// The `fs_errors` code a take answers when the window is full.
    full: u64,
    /// The `fs_errors` code of the last take refused since
    /// [`Self::take_refusal`] last read it.
    refusal: Option<u64>,
}

impl Pages
{
    /// Pages charged through `handle`, mapped into `window`; a take past
    /// the window is refused `full`.
    pub(crate) const fn new(window: PageWindow, handle: u64, full: u64) -> Self
    {
        Self {
            window,
            handle,
            full,
            refusal: None,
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
        // `INIT`'s thread before the tmpfs thread starts, and by the tmpfs
        // thread after.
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
/// in: `/scratch` charged to the jobs node, every other tree to the
/// session-scratch node.
pub(crate) struct Trees
{
    /// The trees, by id less one; `None` for the owner tree of a session
    /// that keeps its owner storage on disk.
    held: [Option<Tree>; 4],
    /// Pages charged to the session-scratch node.
    scratch: Pages,
    /// Pages charged to the jobs node.
    jobs: Pages,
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
        };
        for id in [TEMP, RUNTIME, SCRATCH, OWNER]
        {
            if id == OWNER && owner == OwnerStorage::OnDisk
            {
                continue;
            }
            let mut tree = Tree::new(id, bounds(id));
            let src = trees.pages_of(id);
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

    /// The pages tree `id` is charged to.
    fn pages_of(&mut self, id: u8) -> &mut Pages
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
        let Self {
            held,
            scratch,
            jobs,
        } = self;
        let tree = held.get_mut(usize::from(id.checked_sub(1)?))?.as_mut()?;
        Some((tree, if id == SCRATCH { jobs } else { scratch }))
    }

    /// The root of tree `id`, when it is held.
    pub(crate) fn root(&self, id: u8) -> Option<NodeRef>
    {
        let tree = self.held.get(usize::from(id.checked_sub(1)?))?.as_ref()?;
        Some(tree.root())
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
    pub(crate) fn code(&mut self, id: u8, e: viewd_tmpfs::Error) -> u64
    {
        use viewd_tmpfs::Error;
        match e
        {
            Error::Stale | Error::NotDir => ipc::fs_errors::INVALID_BADGE,
            Error::NotFound => ipc::fs_errors::NOT_FOUND,
            Error::Exists => ipc::fs_errors::EXISTS,
            Error::IsDir => ipc::fs_errors::IS_A_DIRECTORY,
            Error::NotEmpty => ipc::fs_errors::NOT_EMPTY,
            Error::InvalidName => ipc::fs_errors::INVALID_ARGUMENT,
            Error::TooManyNodes | Error::NoSpace => ipc::fs_errors::NO_SPACE,
            Error::Refused => self
                .pages_of(id)
                .take_refusal()
                .unwrap_or(ipc::fs_errors::OUT_OF_MEMORY),
        }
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
