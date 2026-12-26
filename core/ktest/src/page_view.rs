// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/page_view.rs

//! Reads whether a page of an address space is mapped, and with what
//! protection, through a thread of the space (`SYS_THREAD_LIST_PAGES`,
//! core/kernel/docs/syscalls.md).
//!
//! A test that needs to know which frame a page shows writes a tag into the
//! frame through its Memory capability ([`tag_frame`]) and reads it back at the
//! page through the space ([`frame_tag`]): no register or call tells a program a
//! page's physical address, and neither step sets the page's accessed bit.
//!
//! ktest's own space is read through its main thread. A space no thread runs in
//! is read through a [`SpaceView`], a thread created in it and never started.

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    cap_create_cspace, cap_create_thread, cap_delete, memory_write, thread_list_pages,
    thread_read_mem,
};
use syscall_abi::PageRun;

use crate::TestContext;

/// The protection (`PAGE_RUN_*` bits) of the page at `va` in the space
/// `thread` executes in, or `None` when no page is mapped there.
///
/// # Errors
///
/// The syscall's error code.
pub fn page_prot(thread: u64, va: u64) -> Result<Option<u64>, i64>
{
    let mut runs = [PageRun::default(); 1];
    let (count, _) = thread_list_pages(thread, va, &mut runs)?;
    // The listing starts at `va`, so a run of a mapped `va` starts there.
    let [run] = runs;
    Ok((count != 0 && run.va == va).then_some(run.prot))
}

/// Whether the page at `va` is mapped in the space `thread` executes in; a
/// failed listing reads as `Err`.
///
/// # Errors
///
/// A fixed message when the listing fails.
pub fn is_mapped(thread: u64, va: u64) -> Result<bool, &'static str>
{
    page_prot(thread, va)
        .map(|prot| prot.is_some())
        .map_err(|_| "page_view: thread_list_pages failed")
}

/// Words of a page.
const PAGE_WORDS: usize = 512;
/// Word of a page that holds its frame's tag: away from the first words, which
/// tests store to.
const TAG_WORD: usize = 256;
/// Its byte offset in the page.
const TAG_OFFSET: u64 = 8 * TAG_WORD as u64;

/// The page [`tag_frame`] writes into a frame.
#[repr(C, align(4096))]
struct TagPage([AtomicU64; PAGE_WORDS]);

static TAG_PAGE: TagPage = TagPage([const { AtomicU64::new(0) }; PAGE_WORDS]);

/// Write `tag` into the frame at page `page` of the Memory cap `memory` (Map
/// and Write), and zero the rest of it.
///
/// # Safety
/// The frame holds no Rust object of ktest, and no reference to it is live.
///
/// # Errors
///
/// The syscall's error code.
pub unsafe fn tag_frame(memory: u64, page: u64, tag: u64) -> Result<(), i64>
{
    if let Some(word) = TAG_PAGE.0.get(TAG_WORD)
    {
        word.store(tag, Ordering::Relaxed);
    }
    // SAFETY: the caller's contract; the source is the static page, which only
    // this function, called by one test at a time, writes.
    unsafe { memory_write(memory, page, 1, core::ptr::from_ref(&TAG_PAGE) as u64) }
}

/// The tag of the frame the page at `va` shows in the space `thread` executes
/// in ([`tag_frame`]).
///
/// # Errors
///
/// The syscall's error code: `InvalidAddress` when no page is mapped there.
pub fn frame_tag(thread: u64, va: u64) -> Result<u64, i64>
{
    let mut word = [0u8; 8];
    thread_read_mem(thread, va.wrapping_add(TAG_OFFSET), &mut word)?;
    Ok(u64::from_le_bytes(word))
}

/// A never-started thread of an address space, whose cap reads the space's
/// pages; deleted on drop.
pub struct SpaceView
{
    thread: u64,
    cspace: u64,
}

impl SpaceView
{
    /// Create the thread in `aspace`, with a `CSpace` of its own.
    ///
    /// # Errors
    ///
    /// A fixed message naming the call that failed.
    pub fn new(ctx: &TestContext, aspace: u64) -> Result<Self, &'static str>
    {
        let cspace = cap_create_cspace(ctx.memory_base, 1)
            .map_err(|_| "page_view: cap_create_cspace failed")?;
        // From here the guard's drop deletes what was made.
        let mut view = Self { thread: 0, cspace };
        view.thread = cap_create_thread(ctx.memory_base, aspace, cspace, 0, 0, 0)
            .map_err(|_| "page_view: cap_create_thread failed")?;
        Ok(view)
    }

    /// The thread's cap.
    pub fn thread(&self) -> u64
    {
        self.thread
    }

    /// Whether the page at `va` is mapped in the space.
    ///
    /// # Errors
    ///
    /// A fixed message when the listing fails.
    pub fn is_mapped(&self, va: u64) -> Result<bool, &'static str>
    {
        is_mapped(self.thread, va)
    }
}

impl Drop for SpaceView
{
    fn drop(&mut self)
    {
        // Best-effort: a guard has no caller to report to.
        if self.thread != 0
        {
            cap_delete(self.thread).ok();
        }
        cap_delete(self.cspace).ok();
    }
}
