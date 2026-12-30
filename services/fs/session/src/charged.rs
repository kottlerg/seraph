// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/charged.rs

//! Pages charged to a memmgr node, and the window of the driver's address
//! space that maps them (services/fs/docs/fs-driver-protocol.md § Label 23).
//!
//! A session keeps its records in pages charged to its client's node, through
//! the client's charge-only handle to it, and a driver charges the tables that
//! grow with what its clients do to a node of its own, through that node's full
//! handle. Each page is a one-page grant the driver asks memmgr for with
//! `REQUEST_CHARGE_NODE` and a copy of the handle ([`request_page`]). The
//! handle's rights decide what the driver's death does to the page's copies:
//! memmgr revokes those of a page charged through a charge-only handle, and
//! leaves those of a page charged through a full one to their holders
//! (services/memmgr/docs/memory-pool.md § Reclamation). The driver maps a page
//! writable into a window of its own address space
//! ([`PageWindow`]), and gives it back with `RELEASE_MEMORY_CAPS` when it no
//! longer needs it ([`release_page`]), so the charge returns to the node with
//! it. A window is reserved once, at start, for as many pages as the machine
//! has RAM (at most [`crate::pool::MAX_PAGES`]), and holds no page until one
//! is mapped; what the driver keeps of it is one bit per page up to the
//! highest page in use at once. The layout and lifetimes of the session
//! records the pages hold are [`crate::pool`]'s.

use core::num::NonZeroU64;

use crate::ends::{Backing, Ends};
pub use crate::page::Grant;
use crate::page::{Page, PageStore};
use crate::pool::MAX_PAGES;
use ipc::{IpcMessage, fs_errors, memmgr_errors, memmgr_labels};
use std::os::seraph::{mem_map_funded, reserve_pages, startup_info};
use syscall_abi::{MAP_WRITABLE, MSG_DATA_WORDS_MAX, PAGE_SIZE, SyscallError};

/// The window of the driver's address space that maps charged pages, by page
/// number: page `n` lies at `base + n * PAGE_SIZE`. Implements
/// [`PageStore`] over the pages it maps.
pub struct PageWindow
{
    /// First VA of the window.
    base: u64,
    /// Pages the window holds.
    capacity: u32,
    /// The driver's own address space.
    aspace: u64,
    /// One bit per page up to the highest page mapped at once: set while the
    /// page is mapped.
    mapped: Vec<u64>,
    /// The lowest word of `mapped` that may hold a clear bit.
    first_free: usize,
}

impl PageWindow
{
    /// Reserve the window in `aspace`, the driver's own address space: one page
    /// per page of the machine's `ram_pages` of RAM, at most [`MAX_PAGES`],
    /// halved while the arena cannot give that much. The reservation is held
    /// for the process's life (`ReservedRange` has no `Drop`). A window of
    /// no page, which maps none, when not even one page can be had.
    #[must_use]
    pub fn reserve(ram_pages: u64, aspace: u64) -> Self
    {
        let mut want = ram_pages.clamp(1, u64::from(MAX_PAGES));
        loop
        {
            if let Ok(range) = reserve_pages(want)
            {
                return Self {
                    base: range.va_start(),
                    capacity: u32::try_from(want).unwrap_or(0),
                    aspace,
                    mapped: Vec::new(),
                    first_free: 0,
                };
            }
            if want == 1
            {
                return Self {
                    base: 0,
                    capacity: 0,
                    aspace,
                    mapped: Vec::new(),
                    first_free: 0,
                };
            }
            want /= 2;
        }
    }

    /// The VA of page `no`, when the window holds it.
    fn va(&self, no: u32) -> Option<u64>
    {
        if no >= self.capacity
        {
            return None;
        }
        self.base.checked_add(u64::from(no).checked_mul(PAGE_SIZE)?)
    }

    /// The VA page `no` is mapped at, when it is mapped: for a page whose
    /// bytes another address space writes too, which no `Page` reference
    /// may name, read and written only through atomics at this address.
    #[must_use]
    pub fn address(&self, no: u32) -> Option<u64>
    {
        if !self.is_mapped(no)
        {
            return None;
        }
        self.va(no)
    }

    /// The word of `mapped` and the bit in it of page `no`.
    fn bit(no: u32) -> (usize, u64)
    {
        let word = usize::try_from(no / 64).unwrap_or(usize::MAX);
        (word, 1u64.wrapping_shl(no % 64))
    }

    fn is_mapped(&self, no: u32) -> bool
    {
        let (word, bit) = Self::bit(no);
        self.mapped.get(word).is_some_and(|w| w & bit != 0)
    }

    /// The lowest page of the window no page maps.
    fn free_page(&mut self) -> Option<u32>
    {
        while let Some(&word) = self.mapped.get(self.first_free)
        {
            if word != u64::MAX
            {
                let no = u32::try_from(self.first_free)
                    .ok()?
                    .checked_mul(64)?
                    .checked_add((!word).trailing_zeros())?;
                return (no < self.capacity).then_some(no);
            }
            self.first_free = self.first_free.saturating_add(1);
        }
        let no = u32::try_from(self.mapped.len()).ok()?.checked_mul(64)?;
        (no < self.capacity).then_some(no)
    }

    /// Map `cap`, a one-page grant, writable at the lowest free page of the
    /// window. Returns its page number.
    ///
    /// # Errors
    ///
    /// The `fs_errors` code of the refusal, the grant then the caller's
    /// still: `TOO_MANY_OPEN` when the window is full, `OUT_OF_MEMORY` when
    /// the heap cannot grow the page bits or the page tables the map needs
    /// cannot be funded, and `IO_ERROR` when the kernel refuses the map
    /// otherwise.
    pub fn map(&mut self, cap: u64) -> Result<u32, u64>
    {
        let no = self.free_page().ok_or(fs_errors::TOO_MANY_OPEN)?;
        let va = self.va(no).ok_or(fs_errors::TOO_MANY_OPEN)?;
        let (word, bit) = Self::bit(no);
        if word >= self.mapped.len()
        {
            self.mapped
                .try_reserve(1)
                .map_err(|_| fs_errors::OUT_OF_MEMORY)?;
            self.mapped.push(0);
        }
        // SAFETY: va is a page of the window reserved at start for session
        // pages, which only this store maps and unmaps; its bit is clear, so
        // no page is mapped there, and no Rust object or IPC buffer lies in
        // it.
        unsafe { mem_map_funded(cap, self.aspace, va, 0, 1, MAP_WRITABLE) }.map_err(|e| {
            if e == SyscallError::OutOfMemory as i64
            {
                fs_errors::OUT_OF_MEMORY
            }
            else
            {
                fs_errors::IO_ERROR
            }
        })?;
        let w = self.mapped.get_mut(word).ok_or(fs_errors::IO_ERROR)?;
        *w |= bit;
        Ok(no)
    }

    /// Unmap page `no`, freeing its place in the window. `false` when it is
    /// not mapped or the unmap fails: the page then stays mapped and keeps its
    /// place.
    pub fn unmap(&mut self, no: u32) -> bool
    {
        if !self.is_mapped(no)
        {
            return false;
        }
        let Some(va) = self.va(no)
        else
        {
            return false;
        };
        // SAFETY: va maps a session page of the window. A reference into it
        // comes only from `page` or `page_mut` and lives no longer than its
        // borrow of the store, which this `&mut self` excludes, so no live
        // Rust object lies in it; no IPC buffer is mapped in the window.
        if unsafe { syscall::mem_unmap(self.aspace, va, 1) }.is_err()
        {
            return false;
        }
        let (word, bit) = Self::bit(no);
        if let Some(w) = self.mapped.get_mut(word)
        {
            *w &= !bit;
        }
        self.first_free = self.first_free.min(word);
        true
    }
}

impl PageStore for PageWindow
{
    fn page(&self, no: u32) -> Option<&Page>
    {
        if !self.is_mapped(no)
        {
            return None;
        }
        let va = self.va(no)?;
        // SAFETY: page `no` of the window is mapped writable (its bit is
        // set) at a page-aligned VA, the size and alignment of a `Page`, and
        // every bit pattern is a valid `Page`. Only this store writes it: a
        // client a page is lent to holds a map-only cap, which maps it to be
        // read. The borrow of `self` the reference carries keeps `unmap` and
        // `page_mut`, which take `&mut self`, from unmapping or aliasing it
        // while the reference lives.
        Some(unsafe { &*(va as *const Page) })
    }

    fn page_mut(&mut self, no: u32) -> Option<&mut Page>
    {
        if !self.is_mapped(no)
        {
            return None;
        }
        let va = self.va(no)?;
        // SAFETY: as for `page`; the `&mut self` borrow the reference carries
        // makes it the only reference to the page while it lives. A lent page
        // is written before its client's cap is derived, and again only once
        // the kernel counts no mapping of it but this one
        // (`Sessions::release_held`), so no client reads it meanwhile.
        Some(unsafe { &mut *(va as *mut Page) })
    }
}

/// What a driver's sessions keep their pages in: the window that maps them, and
/// the process's reaper, to which their ends go.
pub struct Held
{
    window: PageWindow,
    ends: Ends,
}

impl Held
{
    /// Pages mapped in `window`, their capabilities ended through `ends`.
    #[must_use]
    pub const fn new(window: PageWindow, ends: Ends) -> Self
    {
        Self { window, ends }
    }
}

impl PageStore for Held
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

impl Backing for Held
{
    type Ends = Ends;

    fn ends(&self) -> &Ends
    {
        &self.ends
    }

    fn map(&mut self, cap: u64) -> Result<u32, u64>
    {
        self.window.map(cap)
    }

    fn unmap(&mut self, no: u32) -> bool
    {
        let unmapped = self.window.unmap(no);
        if !unmapped
        {
            std::os::seraph::log!(warn: "session: a page would not unmap");
        }
        unmapped
    }

    fn release(&self, grant: Grant)
    {
        release_page(grant);
    }

    fn revoke(&self, cap: u64) -> Result<(), i64>
    {
        syscall::cap_revoke(cap)
    }

    fn delete(&self, cap: u64)
    {
        let _ = syscall::cap_delete(cap);
    }

    fn derive_lent(&self, cap: u64) -> Option<u64>
    {
        syscall::cap_derive(cap, syscall_abi::RIGHTS_MEM_MAP).ok()
    }

    fn sole_reference(&self, cap: u64) -> bool
    {
        syscall::cap_info(cap, syscall::CAP_INFO_SOLE_REFERENCE) == Ok(1)
    }

    fn mapped_once(&self, cap: u64) -> bool
    {
        syscall::cap_info_memory_mappings(cap, 0, 1) == Ok(1)
    }
}

/// Ask memmgr for one page charged to the node of `handle`, a session
/// client's charge-only handle or the full handle of the driver's own node
/// (`REQUEST_MEMORY_CAPS` with `REQUEST_CHARGE_NODE` and a copy of the
/// handle); at the driver's death memmgr revokes the copies of a page charged
/// through a charge-only handle (services/memmgr/docs/memory-pool.md
/// § Reclamation).
///
/// # Safety
///
/// `ipc_buf` is the calling thread's registered IPC buffer.
///
/// # Errors
///
/// The `fs_errors` code the request that needed the page is answered when
/// memmgr gives none: `LIMIT` at the max of the
/// node or an ancestor, `INVALID_ARGUMENT` for a handle memmgr refuses,
/// `OUT_OF_MEMORY` when memmgr refuses the page for want of memory (the
/// free pool at a floor the node may not take, as outside the system reserve
/// while memory is critical, or memmgr's own arena that cannot grow,
/// `QUOTA`), `TOO_MANY_OPEN` when the driver's `CSpace` has no
/// slot for the copy, and `IO_ERROR` when the call fails or the reply
/// carries no usable page.
pub unsafe fn request_page(handle: u64, ipc_buf: *mut u64) -> Result<Grant, u64>
{
    let info = startup_info();
    let copy = syscall::cap_copy(handle, info.self_cspace, syscall::RIGHTS_EP_SEND)
        .map_err(|_| fs_errors::TOO_MANY_OPEN)?;
    let flags = memmgr_labels::REQUIRE_CONTIGUOUS | memmgr_labels::REQUEST_CHARGE_NODE;
    let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, 1 | (u64::from(flags) << 32))
        .cap(copy)
        .build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer, as the
    // caller guarantees.
    let reply = unsafe { ipc::ipc_call(info.memmgr_endpoint, &msg, ipc_buf) };
    // A failed call moves no cap, and an answered one moved the copy unless
    // the kernel refused the transfer, which leaves the copy the driver's
    // (docs/ipc-design.md § Message Format). A moved copy's handle names
    // nothing, its slot's generation moved on, so its delete fails.
    let _ = syscall::cap_delete(copy);
    let Ok(reply) = reply
    else
    {
        return Err(fs_errors::IO_ERROR);
    };
    match reply.label
    {
        memmgr_errors::SUCCESS =>
        {}
        memmgr_errors::LIMIT => return Err(fs_errors::LIMIT),
        memmgr_errors::INVALID_ARGUMENT => return Err(fs_errors::INVALID_ARGUMENT),
        memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS
        | memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT
        | memmgr_errors::QUOTA =>
        {
            return Err(fs_errors::OUT_OF_MEMORY);
        }
        _ => return Err(fs_errors::IO_ERROR),
    }
    let cap = reply.caps().first().copied();
    let region_id = match ipc::memmgr_grant_layout(&reply)
    {
        Some((&[1], &[id])) => id,
        _ => 0,
    };
    match (cap, region_id)
    {
        (Some(cap), 1..) => Ok(Grant { cap, region_id }),
        (Some(cap), 0) =>
        {
            // A grant that is not one page with an id cannot be given back
            // by name; drop the cap and take the request as refused.
            let _ = syscall::cap_delete(cap);
            Err(fs_errors::IO_ERROR)
        }
        (None, _) => Err(fs_errors::IO_ERROR),
    }
}

/// Give `grant`, unmapped, back to memmgr, which returns its charge to the
/// node it was charged to. A refused release is logged: the page then stays
/// charged until the driver exits.
pub fn release_page(grant: Grant)
{
    let _ = syscall::cap_delete(grant.cap);
    if let Some(region) = NonZeroU64::new(grant.region_id)
    {
        release_region(region);
    }
}

/// Give the page of the region id `region`, whose capability is deleted, back
/// to memmgr, as [`release_page`] does.
pub fn release_region(region: NonZeroU64)
{
    // SAFETY: current_ipc_buf is this thread's registered IPC buffer.
    let released = unsafe {
        release_regions(
            startup_info().memmgr_endpoint,
            &[region.get()],
            std::os::seraph::current_ipc_buf(),
        )
    };
    if !released
    {
        std::os::seraph::log!(warn: "session: a page was not given back");
    }
}

/// Region ids [`release_regions`] sends per `RELEASE_MEMORY_CAPS`: a count
/// word and as many ids as the message's other data words hold.
pub const RELEASE_BATCH: usize = MSG_DATA_WORDS_MAX - 1;

/// Give memmgr back the pages of `ids`, at most [`RELEASE_BATCH`] region
/// ids, whose caps the driver has already unmapped and deleted. Returns
/// whether memmgr took them. A refused or failed release is logged: the
/// pages stay charged to the fs, unreachable from it, until it exits.
///
/// # Safety
///
/// `ipc_buf` is the calling thread's registered IPC buffer.
#[must_use]
pub unsafe fn release_regions(memmgr_ep: u64, ids: &[u64], ipc_buf: *mut u64) -> bool
{
    let mut req = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS).word(0, ids.len() as u64);
    for (i, &id) in ids.iter().enumerate()
    {
        req = req.word(i.saturating_add(1), id);
    }
    let req = req.build();
    loop
    {
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        match unsafe { ipc::ipc_call(memmgr_ep, &req, ipc_buf) }
        {
            Ok(reply) if reply.label == memmgr_errors::SUCCESS => return true,
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Ok(_) | Err(_) =>
            {
                std::os::seraph::log!(warn: "cache: memmgr refused {} released pages", ids.len());
                return false;
            }
        }
    }
}
