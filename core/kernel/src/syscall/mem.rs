// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/mem.rs

//! Memory management syscall handlers.
//!
//! # Adding new memory syscalls
//! Follow `core/kernel/src/syscall/mod.rs` (module docs, "Adding new syscalls"), placing
//! the handler here as a `pub fn sys_mem_*` / `sys_memory_*`, then add a userspace wrapper
//! to `shared/syscall/src/lib.rs`.

#![cfg_attr(
    not(test),
    expect(
        clippy::cast_possible_truncation,
        reason = "u64→usize casts extract page counts and offsets from 64-bit trap frame args. \
                  Seraph is 64-bit only; all values fit in the target type; the casts are in the \
                  cfg(not(test)) handlers, so the lint fires outside the host test build alone"
    )
)]

use super::long_call::Pieces;
#[cfg(not(test))]
use super::{Progress, UserFrame};
#[cfg(not(test))]
use crate::mm::user_span::Target;
// The host-test stubs keep the arch frame type in their signatures.
#[cfg(test)]
use crate::arch::current::trap_frame::TrapFrame;
use syscall::SyscallError;

/// Pages of a mapping syscall's piece (`syscall::long_call::in_pieces`):
/// one leaf table's worth, the 2 MiB pieces of
/// `mm::address_space::region_pieces`. A page costs a page-table walk, a
/// leaf write and a local invalidation, or a pin's one frame-map count, and
/// the pages are as many as the caller names, so each call takes this CPU's
/// pending interrupts and tests whether it continues
/// (`long_call::stops_after_batch`) between two pieces
/// (core/kernel/docs/memory-internals.md § Interrupt Windows of the Mapping
/// Syscalls).
pub(crate) const MAPPING_BATCH_PAGES: u64 = 512;

/// The bytes of a page, as the `u64` the address arithmetic of the mapping
/// calls uses.
const PAGE_BYTES: u64 = crate::mm::PAGE_SIZE as u64;

/// The address `done` pages past `base`, where a continued mapping call or
/// `SYS_MEMORY_WRITE`'s source resumes. The pages lie in the call's checked
/// span, so the sum does not wrap.
fn advanced(base: u64, done: usize) -> u64
{
    base.wrapping_add((done as u64).wrapping_mul(PAGE_BYTES))
}

/// `SYS_MEM_MAP` (16): map a Memory cap's pages into a user address space.
///
/// Arguments, return, and errors: `core/kernel/docs/syscalls.md` § `SYS_MEM_MAP` (16).
#[cfg(not(test))]
pub fn sys_mem_map(tf: UserFrame) -> Result<Progress, SyscallError>
{
    use crate::cap::object::{AddressSpaceObject, MemoryObject};
    use crate::cap::slot::{AsRights, MemRights};

    let memory_idx = tf.arg(0);
    let aspace_idx = tf.arg(1);
    let virt_base = tf.arg(2);
    let offset_pages = tf.arg(3) as usize;
    let page_count = tf.arg(4) as usize;
    let prot_bits = tf.arg(5);

    // ── Validation ────────────────────────────────────────────────────────────

    // The permission bits and the shared-text flag; any other bit is refused
    // before the capability.
    let (prot_bits, shared_text) = split_prot(prot_bits)?;
    // The range lies wholly in the user range, above `USER_VA_FLOOR`; the
    // walk below covers the range clamped as data (`mm::user_page_range`).
    let (virt_base, virt_end) =
        crate::mm::user_page_range::<Target>(virt_base, page_count)?.bounds();
    // Bytes the range spans; `virt_end` lies above `virt_base`, so the
    // difference does not wrap.
    let mapping_size = virt_end.wrapping_sub(virt_base);
    // The pages the pieces walk, from the clamped range: `page_count`
    // architecturally.
    let walk_pages = (mapping_size / PAGE_BYTES) as usize;

    // ── Capability lookup ─────────────────────────────────────────────────────

    let caller_cspace = caller_cspace()?;

    // Resolve Memory cap.
    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let memory_slot = unsafe { super::lookup_cap(caller_cspace, memory_idx, MemRights::MAP) }?;
    let memory_obj_nn = memory_slot.object.ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: tag confirmed Memory; pointer remains valid for the whole syscall
    // (cap held by caller's CSpace; refcount > 0).
    let memory_ref = unsafe { &*(memory_obj_nn.as_ptr().cast::<MemoryObject>()) };

    // The page permissions, decided now so that an executable mapping
    // synchronises instruction fetch before the Memory object's read lock is
    // taken (the sync is a firmware call that waits for every hart, made with
    // no kernel lock held; mm::icache). The bytes it exposes were stored
    // before this call. A refusal is reported where the checks stood, after
    // the range checks below.
    let permissions = map_permissions(prot_bits, memory_slot.rights);
    // The rights `prot_bits` asks for, folded into the address space the
    // mapping loop walks once the refusal has passed (below).
    let permitted = memory_slot.rights_mask(requested_rights(prot_bits));
    if matches!(permissions, Ok((_, true)))
    {
        crate::mm::icache::sync_user_code();
    }

    // The read lock of the bound check: a concurrent `sys_memory_split`
    // shrinks `memory.size` under the write lock. The first piece's frames
    // are pinned under it, and `pin_map_piece` releases it.
    let frame_guard = crate::cap::object::MemoryReadGuard::acquire(memory_ref);
    let span = MapSpan::new(memory_ref, offset_pages, mapping_size)?;
    // The call maps its span in the 2 MiB pieces of `long_call::in_pieces`,
    // each pinned, checked and mapped on its own (`pin_map_piece`), or, when
    // the span is one piece, that piece alone. The first piece is pinned
    // here, under the bound check's hold, so that a refusal of the call's
    // checks below finds nothing mapped.
    let (first_piece, one_piece) = span.first_piece(virt_base, virt_end, walk_pages);
    let first = pin_map_piece(memory_ref, frame_guard, first_piece)?;

    // Revocation/map boundary (core/kernel/docs/memory-internals.md § Frame
    // Map Table). Resolve the handle again now that the frames are pinned: a
    // revoke clears the slot before its issuer reads the mapping count, so
    // either this lookup sees the cleared slot and the map is refused, or the
    // issuer's count sees the pins and every leaf this piece installs. Each
    // later piece resolves it again after its own pins.
    // SAFETY: caller_cspace validated above; lookup_cap checks tag and rights.
    let first_held = unsafe { super::lookup_cap(caller_cspace, memory_idx, MemRights::MAP) }?;
    if first_held.object != memory_slot.object
    {
        return Err(SyscallError::InvalidCapability);
    }

    let (writable, executable) = permissions?;
    // Each leaf records the cap's Write and Execute, whatever `prot_bits`
    // asked for: the most a later SYS_MEM_PROTECT may make of it, and what a
    // text write of SYS_THREAD_WRITE_MEM needs of a read-only page.
    let grant = crate::mm::paging::LeafGrant {
        writable: memory_slot.rights.contains(MemRights::WRITE.erase()),
        executable: memory_slot.rights.contains(MemRights::EXECUTE.erase()),
    };

    // Resolve AddressSpace cap. The address space is selected through the
    // requested rights' mask, so a path past a mispredicted rights refusal
    // walks a null address space (core/kernel/docs/capability-internals.md
    // § Speculative-Execution Hardening); architecturally the refusal has
    // passed, and the select returns the pinned object.
    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let aspace_slot = unsafe { super::lookup_cap(caller_cspace, aspace_idx, AsRights::MAP) }?;
    let (as_ptr, aso_raw) = {
        let obj = aspace_slot.object.ok_or(SyscallError::InvalidCapability)?;
        let aso = crate::arch::nospec::select_ptr(permitted, obj.as_ptr(), core::ptr::null_mut())
            .cast::<AddressSpaceObject>();
        // SAFETY: tag confirmed AddressSpace, and the rights refusal above
        // has passed, so aso is the AddressSpaceObject `aspace_slot` pins.
        let as_inner = unsafe { (*aso).address_space };
        (as_inner, aso)
    };

    // Page-table pages come from the address space's own pool, which its
    // create-time donation seeds: every address space records that donation
    // before it is published, so the kernel page-table pool is never drawn on
    // here (`core/kernel/docs/memory-internals.md` § Page Table Node Ownership).
    // SAFETY: aso_raw is non-null and valid for the lifetime of the cap.
    unsafe { (*aso_raw).require_create_donation() }?;

    let target = MapTarget {
        aspace: as_ptr,
        aso: aso_raw,
        // The memory type is each frame's own (`PageFlags::for_frame`), set
        // by `map_range`.
        flags: crate::mm::paging::PageFlags {
            readable: true,
            writable,
            executable,
            cache: crate::mm::paging::CacheMode::WriteBack,
        },
        grant,
        shared_text,
    };
    if one_piece
    {
        // The capability pin is bound before the frame pins, so that it
        // drops after them, as in the piece walk below.
        let (_held, pins) = (first_held, first);
        // SAFETY: as for each piece of the walk below.
        unsafe { map_piece(&target, virt_base, first_piece, &pins) }?;
        return Ok(Progress::Done);
    }
    // A move closure, so that the target is stored for the walk only on this
    // path, and a one-piece call keeps it in registers.
    let (mut first, slot) = (Some((first_held, first)), &memory_slot);
    let end = super::long_call::in_pieces(
        virt_base,
        walk_pages,
        move |va, pages, _| {
            let piece = span.piece(virt_base, va, pages);
            // The capability pin is declared before the frame pins, so that
            // it drops after them, each with no lock held: a pin's release
            // runs with none, since a last reference frees its object there
            // (`cap::object::release_ref`'s contract).
            let (_held, pins) = if let Some(pinned) = first.take()
            {
                pinned
            }
            else
            {
                // SAFETY: caller_cspace validated above.
                unsafe { pin_later_piece(memory_ref, piece, caller_cspace, memory_idx, slot) }?
            };
            // SAFETY: `aspace_slot` pins the target's address space for the
            // call; the piece is user, its frames those of the Memory cap
            // checked above, pinned by `pins`; no lock is held.
            unsafe { map_piece(&target, va, piece, &pins) }
        },
        super::long_call::stops_after_batch,
    )?;
    Ok(match end
    {
        super::long_call::Pieces::Done => Progress::Done,
        super::long_call::Pieces::Stopped(done) =>
        {
            // Fewer than walk_pages pages, the span the checks above
            // admitted, so none of the three wraps.
            Progress::Continued(tf.continue_call(&[
                (2, advanced(virt_base, done)),
                (3, offset_pages.wrapping_add(done) as u64),
                (4, walk_pages.wrapping_sub(done) as u64),
            ]))
        }
    })
}

/// The span a `SYS_MEM_MAP` maps, or one piece of it: its bytes
/// `[byte_offset, byte_end)` of the Memory object whose base was
/// `memory_phys` at the call's bound check, and their frames
/// `[phys_base, phys_end)`, clamped as data.
#[cfg(not(test))]
#[derive(Clone, Copy)]
struct MapSpan
{
    memory_phys: u64,
    byte_offset: u64,
    byte_end: u64,
    phys_base: u64,
    phys_end: u64,
}

#[cfg(not(test))]
impl MapSpan
{
    /// The span of `mapping_size` bytes from page `offset_pages` of
    /// `memory`, read under its read lock, which the caller holds.
    ///
    /// # Errors
    /// `InvalidArgument` when the span passes the object's end.
    #[expect(
        clippy::inline_always,
        reason = "every SYS_MEM_MAP reads its span once; out of line, a one-page map pays a call and the move of the span through memory"
    )]
    #[inline(always)]
    fn new(
        memory: &crate::cap::object::MemoryObject,
        offset_pages: usize,
        mapping_size: u64,
    ) -> Result<Self, SyscallError>
    {
        let byte_offset = offset_pages
            .checked_mul(crate::mm::PAGE_SIZE)
            .ok_or(SyscallError::InvalidArgument)? as u64;
        let byte_end = byte_offset
            .checked_add(mapping_size)
            .ok_or(SyscallError::InvalidArgument)?;
        if byte_end > memory.size
        {
            return Err(SyscallError::InvalidArgument);
        }
        // The physical span of the mapped pages. It lies inside the Memory
        // object's range, which cannot pass the end of the address space; the
        // checks refuse a span that would rather than wrap it. The span is the
        // offset and the length clamped as data (`nospec::mask_span_u64`), so
        // the frame pins and the mapping loop of a path past a mispredicted
        // bound cover no frame outside the object.
        let (span_offset, span_len) =
            crate::arch::nospec::mask_span_u64(byte_offset, mapping_size, memory.size);
        let phys_base = memory
            .base
            .checked_add(span_offset)
            .ok_or(SyscallError::InvalidArgument)?;
        let phys_end = phys_base
            .checked_add(span_len)
            .ok_or(SyscallError::InvalidArgument)?;
        Ok(Self {
            memory_phys: memory.base,
            byte_offset,
            byte_end,
            phys_base,
            phys_end,
        })
    }

    /// The first piece of this span of `walk_pages` pages mapped at
    /// `[virt_base, virt_end)` (`mm::address_space::first_piece_pages`),
    /// and whether it is the whole span (`mm::address_space::in_one_piece`).
    #[expect(
        clippy::inline_always,
        reason = "every SYS_MEM_MAP cuts its first piece once; out of line, a one-page map pays a call and the move of the piece through memory"
    )]
    #[inline(always)]
    fn first_piece(self, virt_base: u64, virt_end: u64, walk_pages: usize) -> (Self, bool)
    {
        if crate::mm::address_space::in_one_piece(virt_base, virt_end)
        {
            return (self, true);
        }
        let pages = crate::mm::address_space::first_piece_pages(virt_base, walk_pages);
        (self.piece(virt_base, virt_base, pages), false)
    }

    /// Confirm that this piece is still `memory`'s, read under its read
    /// lock, which the caller holds.
    ///
    /// A split between two pieces may have shrunk the object below the
    /// piece, whose frames a retype of the tail may then carve. A split keeps
    /// the object's base, and a merge keeps the surviving object's and
    /// consumes the other only when one slot names it, which the caller's
    /// re-lookup then finds freed; so an object whose base and size still
    /// cover the piece holds every frame of it.
    ///
    /// # Errors
    /// `InvalidArgument` when the piece left the object.
    fn check_in(&self, memory: &crate::cap::object::MemoryObject) -> Result<(), SyscallError>
    {
        if memory.base == self.memory_phys && self.byte_end <= memory.size
        {
            Ok(())
        }
        else
        {
            Err(SyscallError::InvalidArgument)
        }
    }

    /// The piece of this span, mapped at `virt_base`, that maps the `pages`
    /// pages from `va`, which lie in the span.
    fn piece(self, virt_base: u64, va: u64, pages: usize) -> Self
    {
        // The piece lies in the span, so no offset or end passes the span's.
        let delta = va.wrapping_sub(virt_base);
        let len = (pages as u64).wrapping_mul(crate::mm::PAGE_SIZE as u64);
        let byte_offset = self.byte_offset.wrapping_add(delta);
        let phys_base = self.phys_base.wrapping_add(delta);
        Self {
            memory_phys: self.memory_phys,
            byte_offset,
            byte_end: byte_offset.wrapping_add(len),
            phys_base,
            phys_end: phys_base.wrapping_add(len),
        }
    }
}

/// Pin the frames of `piece`, one 2 MiB piece of a `SYS_MEM_MAP` span, at
/// most [`MAPPING_BATCH_PAGES`] frames (`FramePins`), under `guard`,
/// `memory`'s read lock, and confirm under it, with them counted, that the
/// piece lies at or above the object's page-rounded retype cursor; then
/// release `guard`. The caller has confirmed under the same hold that the
/// piece is the object's: the first piece's span was read under it
/// (`MapSpan::new`), and each later piece checks it (`MapSpan::check_in`). On every return the lock is released
/// before the pins drop, but one: a failed pin lowers the counts it raised
/// inside `FramePins::pin`, under the lock and within the piece. The pin
/// loop opens no window, so the hold masks a waiting writer for one piece at
/// most.
///
/// Retype/map boundary (docs/capability-model.md § Typed Memory): the frames
/// are pinned and fenced before the cursor is read. A retype publishes its
/// cursor before it reads the frame map, so with the fences on both sides
/// either this call sees the retype's cursor or the retype sees the pins
/// (core/kernel/docs/memory-internals.md § Frame Map Table). Every live
/// retype lies below the cursor, so a piece at or above the page-rounded
/// cursor holds none, and none can be carved under the pinned frames while
/// the caller maps them.
///
/// Once the pins stand, each party the lock ordered against the caller is
/// ordered by them instead:
/// - a retype (`cap::retype::retype_allocate`) publishes its cursor and then
///   refuses an advance over any frame `frame_map::any_mapped` finds
///   counted, which covers the pins, whether it carves this object or a tail
///   a later split took from it;
/// - a revocation clears the slot before its issuer reads the mapping count,
///   which covers the pins, and the caller's re-lookup runs after them (the
///   revocation/map boundary);
/// - a split (`sys_memory_split`) reads no mapping and no pin: one that lands
///   while the caller maps the piece leaves what the same split after the
///   piece leaves, the leaves on the frames it moves to the tail included, so
///   the piece is ordered before it, and the next piece's check sees it.
///
/// # Errors
/// `InvalidArgument` when the piece lies below the cursor;
/// `FramePins::pin`'s errors.
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "every SYS_MEM_MAP pins its first piece; out of line, a one-page map pays a call \
              and the piece passed through memory"
)]
#[inline(always)]
fn pin_map_piece(
    memory: &crate::cap::object::MemoryObject,
    guard: crate::cap::object::MemoryReadGuard<'_>,
    piece: MapSpan,
) -> Result<FramePins, SyscallError>
{
    let pins = FramePins::pin(piece.phys_base, piece.phys_end)?;
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    let retyped_end = crate::cap::retype::current_bump(memory)
        .div_ceil(crate::mm::PAGE_SIZE as u64)
        .saturating_mul(crate::mm::PAGE_SIZE as u64);
    let refused = piece.byte_offset < retyped_end;
    drop(guard);
    if refused
    {
        return Err(SyscallError::InvalidArgument);
    }
    Ok(pins)
}

/// Pin a piece of a `SYS_MEM_MAP` span after its first, under a hold of
/// `memory`'s read lock of its own: confirm that the piece is still the
/// object's (`MapSpan::check_in`) and pin it (`pin_map_piece`); then, past
/// the revocation/map boundary as for the first piece, resolve `handle` in
/// `cspace` again and confirm that it still names `memory_slot`'s object.
/// The capability pin comes first in the pair, so that a caller that binds
/// the pair in order drops it after the frame pins, each with no lock held.
///
/// # Errors
/// `MapSpan::check_in`'s, `pin_map_piece`'s and `lookup_cap`'s;
/// `InvalidCapability` when the handle names another object.
///
/// # Safety
/// `cspace` is the caller's validated `CSpace`, and `memory` the object
/// `memory_slot` pins.
#[cfg(not(test))]
unsafe fn pin_later_piece(
    memory: &crate::cap::object::MemoryObject,
    piece: MapSpan,
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
    memory_slot: &super::PinnedCap,
) -> Result<(super::PinnedCap, FramePins), SyscallError>
{
    let guard = crate::cap::object::MemoryReadGuard::acquire(memory);
    piece.check_in(memory)?;
    let pins = pin_map_piece(memory, guard, piece)?;
    // SAFETY: the caller's contract; lookup_cap checks tag and rights.
    let held = unsafe { super::lookup_cap(cspace, handle, crate::cap::slot::MemRights::MAP) }?;
    if held.object != memory_slot.object
    {
        return Err(SyscallError::InvalidCapability);
    }
    Ok((held, pins))
}

/// Where and how a `SYS_MEM_MAP` maps its pieces: the address space, its
/// object, the leaves' flags and grant, and whether the frames are marked as
/// shared text.
#[cfg(not(test))]
struct MapTarget
{
    aspace: *const crate::mm::address_space::AddressSpace,
    aso: *const crate::cap::object::AddressSpaceObject,
    flags: crate::mm::paging::PageFlags,
    grant: crate::mm::paging::LeafGrant,
    shared_text: bool,
}

/// Map `piece` of a `SYS_MEM_MAP` span at `va` into `target`, its frames
/// pinned by `pins`: mark them as shared text when the target says so, map
/// them ([`map_range`]), then promote each window the piece completed
/// (core/kernel/docs/memory-internals.md § Large Leaves).
///
/// # Errors
/// `OutOfMemory` when a page table cannot be allocated; the pages before it
/// stay mapped.
///
/// # Safety
/// `target`'s address space and object are pinned for the call; `va` and the
/// piece's length lie in the user range; `pins` pins the piece's frames,
/// those of a Memory cap the caller checked; no lock is held.
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "every SYS_MEM_MAP maps its first piece; out of line, a one-page map pays a call \
              and the target and the piece passed through memory"
)]
#[inline(always)]
unsafe fn map_piece(
    target: &MapTarget,
    va: u64,
    piece: MapSpan,
    pins: &FramePins,
) -> Result<(), SyscallError>
{
    // Every check has passed: mark the frames as shared text before any leaf
    // names them, under the pins, which keep each count nonzero so the mark
    // stands until the frame's last mapping goes
    // (core/kernel/docs/memory-internals.md § Frame Map Table).
    if target.shared_text
    {
        pins.mark_shared_text();
    }
    // The piece lies in the user range, so its end does not wrap.
    let virts = va..va.wrapping_add(piece.phys_end.wrapping_sub(piece.phys_base));
    // SAFETY: the caller's contract.
    unsafe {
        map_range(
            target.aspace,
            target.aso,
            virts.clone(),
            piece.phys_base..piece.phys_end,
            target.flags,
            target.grant,
        )
    }?;
    // SAFETY: the caller's contract; no lock is held.
    unsafe { promote_range(target.aspace, target.aso, virts, piece.phys_base) };
    Ok(())
}

/// Map the pages of `virts`, one 2 MiB piece of a `SYS_MEM_MAP` span, to
/// the frames of `phys`, in order: `flags` with each frame's memory type,
/// and `grant` recorded in each leaf. A whole group of the range (a RISC-V
/// Svnapot 64 KiB group) whose address and frame are both group-aligned is
/// mapped in one step, already coalesced; every other page, and a group that
/// step declines, page by page (core/kernel/docs/memory-internals.md § NAPOT
/// Contiguity (RISC-V)), in one [`LeafPiece`], so that the leaves the piece
/// replaces cost one remote invalidation. Either way a call leaves what
/// mapping page by page leaves: the pages before the first that fails stay
/// mapped, and that one fails with `OutOfMemory`. The caller promotes the
/// windows the piece completed (core/kernel/docs/memory-internals.md § Large
/// Leaves).
///
/// [`LeafPiece`]: crate::mm::address_space::LeafPiece
///
/// # Safety
/// `aso` is a live `AddressSpaceObject` and `aspace` its `AddressSpace`, both
/// pinned for the call; `virts` is one piece of the user range, and `phys`
/// a range of 4 KiB-aligned frames of a Memory cap the caller pins for the
/// call. The caller holds no lock.
#[cfg(not(test))]
// Inlined into SYS_MEM_MAP, its one caller: out of line, every map, a one-page
// map included, pays a call, a frame and the callee-saved spills of the loop.
#[inline(always)]
unsafe fn map_range(
    aspace: *const crate::mm::address_space::AddressSpace,
    aso: *const crate::cap::object::AddressSpaceObject,
    virts: core::ops::Range<u64>,
    phys: core::ops::Range<u64>,
    flags: crate::mm::paging::PageFlags,
    grant: crate::mm::paging::LeafGrant,
) -> Result<(), SyscallError>
{
    use crate::arch::current::paging::USER_MAP_GROUP_PAGES;
    use crate::mm::PAGE_SIZE;

    // SAFETY: the caller's contract.
    let aspace = unsafe { &*aspace };
    // SAFETY: the caller's contract.
    let aso = unsafe { &*aso };
    let group_bytes = (USER_MAP_GROUP_PAGES as u64).wrapping_mul(PAGE_SIZE as u64);
    // The piece's pages; the range is one piece, at most 512 pages.
    let pages = (virts.end.wrapping_sub(virts.start) / PAGE_BYTES) as usize;
    // A one-page call maps its page with the page's own invalidation: a piece
    // spares nothing for one leaf.
    if pages == 1
    {
        // SAFETY: the caller's contract, for the one page.
        return unsafe {
            aspace.map_page_pooled(
                virts.start,
                phys.start,
                flags.for_frame(phys.start),
                grant,
                aso,
            )
        }
        .map_err(|()| SyscallError::OutOfMemory);
    }
    // SAFETY: aso wraps aspace, both pinned for the call; the piece is
    // page-aligned in the user half; no lock is held (the caller's contract).
    let mut piece =
        unsafe { crate::mm::address_space::LeafPiece::begin(aspace, aso, virts.start, pages) };
    let mut virt = virts.start;
    let mut frame = phys.start;
    while virt < virts.end && frame < phys.end
    {
        // Each lies below its range's end, so neither difference wraps.
        let group_flags = (group_bytes > PAGE_SIZE as u64
            && virts.end.wrapping_sub(virt) >= group_bytes
            && phys.end.wrapping_sub(frame) >= group_bytes
            && (virt | frame).is_multiple_of(group_bytes))
        .then(|| flags.for_frames(frame, group_bytes))
        .flatten();
        let step = if let Some(group_flags) = group_flags
            // SAFETY: the caller's contract, for each page of the group, which
            // lies in both ranges.
            && unsafe { aspace.map_group_pooled(virt, frame, group_flags, grant, aso) }
        {
            group_bytes
        }
        else
        {
            // SAFETY: the caller's contract, for this page.
            unsafe { piece.map_page(virt, frame, flags.for_frame(frame), grant) }
                .map_err(|()| SyscallError::OutOfMemory)?;
            PAGE_SIZE as u64
        };
        // Both stay at most their range's end, which does not wrap.
        virt = virt.wrapping_add(step);
        frame = frame.wrapping_add(step);
    }
    Ok(())
}

/// Make each 2 MiB window that the `SYS_MEM_MAP` range `virts`, mapped from
/// the frames at `phys_start`, completed one large leaf when it is one
/// translation (core/kernel/docs/memory-internals.md § Large Leaves). A
/// call's pages and frames share one offset, so a window it completed can be
/// one translation only when that offset is a multiple of 2 MiB: one compare
/// spares every other map the walk.
///
/// # Safety
/// `aso` is a live `AddressSpaceObject` and `aspace` its `AddressSpace`, both
/// pinned for the call; `virts` lies in the user half; the caller holds no
/// lock.
#[cfg(not(test))]
unsafe fn promote_range(
    aspace: *const crate::mm::address_space::AddressSpace,
    aso: *const crate::cap::object::AddressSpaceObject,
    virts: core::ops::Range<u64>,
    phys_start: u64,
)
{
    if (virts.start ^ phys_start) & (crate::mm::address_space::LARGE_WINDOW_BYTES - 1) == 0
    {
        // SAFETY: the caller's contract.
        let aspace = unsafe { &*aspace };
        // SAFETY: the caller's contract.
        let aso = unsafe { &*aso };
        // SAFETY: the caller's contract: the range is in the user half, aso
        // wraps aspace, and no lock is held.
        unsafe { aspace.promote_windows(virts.start, virts.end, aso) };
    }
}

/// The `(writable, executable)` permissions of a `SYS_MEM_MAP` leaf, per
/// `core/kernel/docs/syscalls.md` § `SYS_MEM_MAP` (16): the permission bits
/// `prot_bits` when non-zero, else the Memory cap's own `rights`.
///
/// # Errors
/// - `InsufficientRights`: `prot_bits` asks for write or execute that
///   `rights` lacks.
/// - `WxViolation`: the result is both writable and executable
///   (docs/capability-model.md § Memory).
#[cfg(not(test))]
fn map_permissions(
    prot_bits: u64,
    rights: crate::cap::slot::Rights,
) -> Result<(bool, bool), SyscallError>
{
    use crate::cap::slot::MemRights;

    let (writable, executable) = if prot_bits != 0
    {
        let w = (prot_bits & syscall::MAP_WRITABLE) != 0;
        let x = (prot_bits & syscall::MAP_EXECUTABLE) != 0;
        if w && !rights.contains(MemRights::WRITE.erase())
        {
            return Err(SyscallError::InsufficientRights);
        }
        if x && !rights.contains(MemRights::EXECUTE.erase())
        {
            return Err(SyscallError::InsufficientRights);
        }
        (w, x)
    }
    else
    {
        (
            rights.contains(MemRights::WRITE.erase()),
            rights.contains(MemRights::EXECUTE.erase()),
        )
    };
    if writable && executable
    {
        return Err(SyscallError::WxViolation);
    }
    Ok((writable, executable))
}

/// The permission bits of a `SYS_MEM_MAP` or `SYS_MEM_PROTECT` `prot_bits`.
const PROT_PERMISSIONS: u64 = syscall::MAP_READ | syscall::MAP_WRITABLE | syscall::MAP_EXECUTABLE;

/// Refuse a `prot_bits` with a bit outside the permission bits and
/// `flags`, the bits beside them that the call takes: `MAP_SHARED_TEXT` for
/// `SYS_MEM_MAP`, none for `SYS_MEM_PROTECT`.
///
/// # Errors
/// `InvalidArgument`: `prot_bits` sets such a bit.
fn prot_known(prot_bits: u64, flags: u64) -> Result<(), SyscallError>
{
    if prot_bits & !(PROT_PERMISSIONS | flags) == 0
    {
        Ok(())
    }
    else
    {
        Err(SyscallError::InvalidArgument)
    }
}

/// The permission bits of a `SYS_MEM_MAP` `prot_bits`, and whether it sets
/// `MAP_SHARED_TEXT`.
///
/// # Errors
/// `InvalidArgument`: `prot_bits` sets any other bit ([`prot_known`]).
fn split_prot(prot_bits: u64) -> Result<(u64, bool), SyscallError>
{
    prot_known(prot_bits, syscall::MAP_SHARED_TEXT)?;
    Ok((
        prot_bits & PROT_PERMISSIONS,
        prot_bits & syscall::MAP_SHARED_TEXT != 0,
    ))
}

/// The Memory rights a `SYS_MEM_MAP` or `SYS_MEM_PROTECT` `prot_bits` asks
/// for: its `MAP_WRITABLE` and `MAP_EXECUTABLE` bits, which are the Memory
/// rights' `WRITE` and `EXECUTE` bits (`abi/syscall` asserts it). The mask
/// [`super::PinnedCap::rights_mask`] gives for them is the handlers' rights
/// fold.
fn requested_rights(prot_bits: u64) -> crate::cap::slot::Rights
{
    crate::cap::slot::Rights::from_mask(
        prot_bits & (syscall::MAP_WRITABLE | syscall::MAP_EXECUTABLE),
    )
}

/// Frame-map pins over a span of frames, held by each piece of a
/// `sys_mem_map` (`pin_map_piece`), from before the retype-cursor check until
/// the piece is mapped, and by each batch of a direct-map store
/// (`store_batch`) until the stores are done, and dropped (each count
/// lowered) when the guard drops. A span is one piece at most, so no loop of
/// the guard opens an interrupt window.
#[cfg(not(test))]
struct FramePins
{
    /// First frame of the span.
    phys: u64,
    /// End of the span, exclusive.
    end: u64,
    /// Frames from `phys` whose count this guard raised.
    pages: usize,
}

#[cfg(not(test))]
impl FramePins
{
    /// Raise the count of each frame in `[phys, end)`, at most one piece's
    /// [`MAPPING_BATCH_PAGES`] frames, under the Memory object's read lock:
    /// a `sys_mem_map` piece's (`pin_map_piece`), or a direct-map store
    /// batch's, which pins fewer frames than a piece.
    ///
    /// # Errors
    /// `OutOfMemory` when a frame's count is saturated; nothing stays pinned.
    #[expect(
        clippy::inline_always,
        reason = "SYS_MEM_MAP and each direct-map store batch pin; out of line, every map pays a \
                  call, a frame and the callee-saved spills of the loop"
    )]
    #[inline(always)]
    fn pin(phys: u64, end: u64) -> Result<Self, SyscallError>
    {
        let mut pins = Self {
            phys,
            end,
            pages: 0,
        };
        for frame in (phys..end).step_by(crate::mm::PAGE_SIZE)
        {
            crate::mm::frame_map::raise(frame).map_err(|()| SyscallError::OutOfMemory)?;
            // Bounded by the span's frame count, a `usize`: cannot saturate.
            pins.pages = pins.pages.saturating_add(1);
        }
        Ok(pins)
    }

    /// Mark each pinned frame as shared text (`SYS_MEM_MAP` with
    /// `MAP_SHARED_TEXT`). Each holds this guard's count, so each mark
    /// stands until the frame's last count is lowered. Runs with no lock
    /// held, over one piece's frames at most.
    fn mark_shared_text(&self)
    {
        for frame in (self.phys..self.end)
            .step_by(crate::mm::PAGE_SIZE)
            .take(self.pages)
        {
            crate::mm::frame_map::mark_shared_text(frame);
        }
    }

    /// The direct-map address of the span's first frame, and the span's
    /// bytes.
    fn span(&self) -> (*mut u8, usize)
    {
        let virt = crate::mm::paging::phys_to_virt(self.phys);
        // The span is a batch of a direct-map store, at most a few pages.
        (virt as *mut u8, self.end.wrapping_sub(self.phys) as usize)
    }
}

#[cfg(not(test))]
impl Drop for FramePins
{
    /// Lower each count the guard raised, one piece's frames at most. A
    /// `sys_mem_map` piece's pins drop with no lock held; a store batch's,
    /// and a partial pin of a `sys_mem_map` piece (`pin_map_piece`), under a
    /// Memory object's read lock.
    fn drop(&mut self)
    {
        for frame in (self.phys..self.end)
            .step_by(crate::mm::PAGE_SIZE)
            .take(self.pages)
        {
            crate::mm::frame_map::lower(frame);
        }
    }
}

// Test stub.
#[cfg(test)]
pub fn sys_mem_map(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

// ── SYS_MEM_UNMAP ─────────────────────────────────────────────────────────────

/// `SYS_MEM_UNMAP` (17): remove page mappings from a user address space.
///
/// Arguments, flags, return, and errors: `core/kernel/docs/syscalls.md` § `SYS_MEM_UNMAP` (17);
/// page-table reclaim: `core/kernel/docs/memory-internals.md` § Page Table Node Ownership.
/// Unmapping a page that is not mapped is a no-op. The span is cleared in
/// 2 MiB pieces, and the call is continued between two of them when its CPU
/// owes work (core/kernel/docs/syscalls.md § Continued Syscalls).
#[cfg(not(test))]
pub fn sys_mem_unmap(tf: UserFrame) -> Result<Progress, SyscallError>
{
    use crate::cap::object::AddressSpaceObject;
    use crate::cap::slot::AsRights;
    use crate::mm::PAGE_SIZE;
    use crate::syscall::current_tcb;
    use syscall::MEM_UNMAP_RECLAIM_PTS;

    let aspace_idx = tf.arg(0);
    let virt_base = tf.arg(1);
    let page_count = tf.arg(2) as usize;
    let flags = tf.arg(3);

    // ── Validation ────────────────────────────────────────────────────────────

    // The range lies wholly in the user range, above `USER_VA_FLOOR`; the
    // walk below covers the range clamped as data (`mm::user_page_range`).
    let (virt_base, virt_end) =
        crate::mm::user_page_range::<Target>(virt_base, page_count)?.bounds();
    // The page count the region teardown walks, from the clamped range: it is
    // `page_count` architecturally, and 0 on a path past a mispredicted check.
    let page_count = virt_end
        .wrapping_sub(virt_base)
        .checked_div(PAGE_SIZE as u64)
        .and_then(|pages| usize::try_from(pages).ok())
        .unwrap_or(0);

    // ── Capability lookup ─────────────────────────────────────────────────────

    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let aspace_slot = unsafe { super::lookup_cap(caller_cspace, aspace_idx, AsRights::MAP) }?;
    let (as_ptr, aso_raw) = {
        let obj = aspace_slot.object.ok_or(SyscallError::InvalidCapability)?;
        let aso = obj.as_ptr().cast::<AddressSpaceObject>();
        // SAFETY: tag confirmed AddressSpace; aso is a valid AddressSpaceObject.
        let as_inner = unsafe { (*aso).address_space };
        (as_inner, aso)
    };

    // ── Unmap ───────────────────────────────────────────────────────────────

    // SAFETY: as_ptr is the AddressSpace of the AddressSpaceObject
    // `aspace_slot` pins for the call.
    let aspace = unsafe { &*as_ptr };
    // SAFETY: aso_raw is the AddressSpaceObject `aspace_slot` pins for the
    // call.
    let aso = unsafe { &*aso_raw };
    let tables = if flags & MEM_UNMAP_RECLAIM_PTS == 0
    {
        crate::mm::paging::EmptyTables::Keep
    }
    else
    {
        crate::mm::paging::EmptyTables::Reclaim
    };
    // One page that keeps its tables is cleared with the page's own
    // invalidation, as a piece of one page would be, without the piece walk.
    if page_count == 1 && tables == crate::mm::paging::EmptyTables::Keep
    {
        // SAFETY: aso wraps aspace, both resolved from the same capability;
        // the page is user-range (validated above); no lock is held.
        unsafe { aspace.unmap_page(virt_base, aso) };
        return Ok(Progress::Done);
    }
    // A span of one piece is cleared with no piece walk.
    if crate::mm::address_space::in_one_piece(virt_base, virt_end)
    {
        // SAFETY: as for each piece of the walk below.
        unsafe { aspace.unmap_piece(virt_base, page_count, aso, tables) };
        return Ok(Progress::Done);
    }
    // The span in 2 MiB pieces, each cleared, invalidated and released under
    // one `pt_lock` hold (`AddressSpace::unmap_piece`), an absent table
    // passed over whole, and with `MEM_UNMAP_RECLAIM_PTS` each table the
    // clear left empty reclaimed to the AS's pool.
    let end = super::long_call::in_pieces(
        virt_base,
        page_count,
        |va, pages, _| {
            // SAFETY: aso wraps aspace, both resolved from the same
            // capability; the piece is page-aligned and user-range (validated
            // above); no lock is held.
            unsafe { aspace.unmap_piece(va, pages, aso, tables) };
            Ok::<(), SyscallError>(())
        },
        super::long_call::stops_after_batch,
    )?;
    Ok(match end
    {
        super::long_call::Pieces::Done => Progress::Done,
        super::long_call::Pieces::Stopped(done) =>
        {
            // Fewer than page_count pages, so neither wraps.
            Progress::Continued(tf.continue_call(&[
                (1, advanced(virt_base, done)),
                (2, page_count.wrapping_sub(done) as u64),
            ]))
        }
    })
}

// Test stub.
#[cfg(test)]
pub fn sys_mem_unmap(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

// ── SYS_MEM_PROTECT ───────────────────────────────────────────────────────────

/// `SYS_MEM_PROTECT` (18): change permission flags on existing page mappings.
///
/// Arguments, return, and errors: `core/kernel/docs/syscalls.md` § `SYS_MEM_PROTECT` (18).
#[cfg(not(test))]
pub fn sys_mem_protect(tf: UserFrame) -> Result<Progress, SyscallError>
{
    use crate::cap::object::AddressSpaceObject;
    use crate::cap::slot::{AsRights, MemRights};
    use crate::mm::paging::PageFlags;
    use crate::syscall::current_tcb;

    let memory_idx = tf.arg(0);
    let aspace_idx = tf.arg(1);
    let virt_base = tf.arg(2);
    let page_count = tf.arg(3) as usize;
    let prot_bits = tf.arg(4);

    // ── Validation ────────────────────────────────────────────────────────────

    // The range lies wholly in the user range, above `USER_VA_FLOOR`; the
    // walk below covers the range clamped as data (`mm::user_page_range`).
    let (virt_base, virt_end) =
        crate::mm::user_page_range::<Target>(virt_base, page_count)?.bounds();

    // Parse new protection bits (MAP_WRITABLE / MAP_EXECUTABLE share the Memory
    // rights bit positions; asserted in abi/syscall).
    let writable = (prot_bits & syscall::MAP_WRITABLE) != 0;
    let executable = (prot_bits & syscall::MAP_EXECUTABLE) != 0;

    // The permission bits alone, and W^X: any other bit, `MAP_SHARED_TEXT`
    // included, is refused before the capability. Both tests share one branch,
    // so a valid call pays one test.
    if (writable && executable) || prot_bits & !PROT_PERMISSIONS != 0
    {
        prot_known(prot_bits, 0)?;
        return Err(SyscallError::WxViolation);
    }

    // ── Capability lookup ─────────────────────────────────────────────────────

    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // Memory cap authorises the permission level.
    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let memory_slot = unsafe { super::lookup_cap(caller_cspace, memory_idx, MemRights::MAP) }?;
    // Verify object pointer is valid; rights are read from the slot directly.
    let _ = memory_slot.object.ok_or(SyscallError::InvalidCapability)?;
    let memory_rights = memory_slot.rights;

    // Requested permissions must be a subset of what the Memory cap allows.
    // The requested rights' mask selects the address space the protect loop
    // walks, so a path past a mispredicted refusal walks a null address space
    // (core/kernel/docs/capability-internals.md § Speculative-Execution
    // Hardening); architecturally the refusal has passed, and the select
    // returns the pinned object.
    let permitted = memory_slot.rights_mask(requested_rights(prot_bits));
    if writable && !memory_rights.contains(MemRights::WRITE.erase())
    {
        return Err(SyscallError::InsufficientRights);
    }
    if executable && !memory_rights.contains(MemRights::EXECUTE.erase())
    {
        return Err(SyscallError::InsufficientRights);
    }

    let page_flags = PageFlags {
        readable: true,
        writable,
        executable,
        cache: crate::mm::paging::CacheMode::WriteBack,
    };

    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let aspace_slot = unsafe { super::lookup_cap(caller_cspace, aspace_idx, AsRights::MAP) }?;
    let (as_ptr, aso_raw) = {
        let obj = aspace_slot.object.ok_or(SyscallError::InvalidCapability)?;
        let aso = crate::arch::nospec::select_ptr(permitted, obj.as_ptr(), core::ptr::null_mut())
            .cast::<AddressSpaceObject>();
        // SAFETY: tag confirmed AddressSpace, and the rights refusal above
        // has passed, so aso is the AddressSpaceObject `aspace_slot` pins.
        let as_obj = unsafe { &*aso };
        (as_obj.address_space, aso)
    };

    // Making a page executable may expose bytes stored through its earlier
    // writable mapping; instruction fetch must see them before the first leaf
    // below turns executable. A protect to executable synchronises even when
    // the pages are executable already: it is the route by which a process
    // that wrote code through a writable alias of an executable frame makes
    // the code visible (mm::icache). No lock is held here.
    if executable
    {
        crate::mm::icache::sync_user_code();
    }

    // ── Protect loop ──────────────────────────────────────────────────────────

    // Each page is also bounded by its own leaf's grant, the Write and Execute
    // of the capability that mapped it: the Memory cap named here authorises
    // the call, not the frames under the range. A page that refuses stops the
    // call with the pages before it already changed. The span is protected in
    // 2 MiB pieces (`protect_piece`).
    // SAFETY: as_ptr is the AddressSpace of the AddressSpaceObject
    // `aspace_slot` pins for the call.
    let aspace = unsafe { &*as_ptr };
    // SAFETY: aso_raw is that AddressSpaceObject, pinned for the call.
    let aso = unsafe { &*aso_raw };
    // The pages the pieces walk, from the clamped range: `page_count`
    // architecturally.
    let walk_pages = (virt_end.wrapping_sub(virt_base) / PAGE_BYTES) as usize;
    // One page is protected with the page's own invalidation, inline here,
    // as a piece spares nothing for one leaf.
    if walk_pages == 1
    {
        // SAFETY: as for each piece of the walk below.
        if unsafe { aspace.protect_page(virt_base, page_flags, aso) }
            .map_err(|e| protect_refused(&e))?
        {
            // SAFETY: the page is in the user half; aso wraps aspace; no
            // pt_lock is held.
            unsafe { aspace.promote_windows(virt_base, virt_base.wrapping_add(PAGE_BYTES), aso) };
        }
        return Ok(Progress::Done);
    }
    // A span of one piece is protected with no piece walk.
    if crate::mm::address_space::in_one_piece(virt_base, virt_end)
    {
        // SAFETY: as for each piece of the walk below.
        unsafe { protect_piece(aspace, aso, virt_base, walk_pages, page_flags) }?;
        return Ok(Progress::Done);
    }
    let end = super::long_call::in_pieces(
        virt_base,
        walk_pages,
        |va, pages, _| {
            // SAFETY: aso wraps aspace, both pinned for the call; the piece
            // is page-aligned in the user half (validated above); no lock is
            // held.
            unsafe { protect_piece(aspace, aso, va, pages, page_flags) }
        },
        super::long_call::stops_after_batch,
    )?;
    Ok(match end
    {
        super::long_call::Pieces::Done => Progress::Done,
        super::long_call::Pieces::Stopped(done) =>
        {
            // Fewer than walk_pages pages, so neither wraps.
            Progress::Continued(tf.continue_call(&[
                (2, advanced(virt_base, done)),
                (3, walk_pages.wrapping_sub(done) as u64),
            ]))
        }
    })
}

/// Protect the `pages` pages from `va`, one 2 MiB piece of a
/// `SYS_MEM_PROTECT` span, to `flags`, in one `LeafPiece`, so that the leaves
/// the piece narrows cost one remote invalidation; then make each window the
/// protect left one translation one large leaf again
/// (core/kernel/docs/memory-internals.md § Large Leaves). Each page is also
/// bounded by its own leaf's grant, the Write and Execute of the capability
/// that mapped it; a page that refuses ends the piece with the pages before
/// it already changed.
///
/// # Errors
/// `InvalidAddress` for a page not mapped; `InsufficientRights` for one
/// whose grant refuses `flags`; `InvalidArgument` when a large leaf cannot
/// be split.
///
/// # Safety
/// `aso` wraps `aspace`, both pinned for the call; the piece is page-aligned
/// in the user half; no lock is held.
#[cfg(not(test))]
unsafe fn protect_piece(
    aspace: &crate::mm::address_space::AddressSpace,
    aso: &crate::cap::object::AddressSpaceObject,
    va: u64,
    pages: usize,
    flags: crate::mm::paging::PageFlags,
) -> Result<(), SyscallError>
{
    // The first and last page whose window the protect may have left one
    // translation.
    let mut candidates: Option<(u64, u64)> = None;
    {
        // SAFETY: the caller's contract.
        let mut piece =
            unsafe { crate::mm::address_space::LeafPiece::begin(aspace, aso, va, pages) };
        // The piece lies in the user half, so its pages do not wrap.
        let piece_end = va.wrapping_add((pages as u64).wrapping_mul(PAGE_BYTES));
        for virt in (va..piece_end).step_by(crate::mm::PAGE_SIZE)
        {
            // SAFETY: virt is in the user range (the caller's contract).
            // Whether it is mapped is checked by protect_page itself under
            // pt_lock, which refuses an unmapped page with NotMapped.
            let may_promote =
                unsafe { piece.protect_page(virt, flags) }.map_err(|e| protect_refused(&e))?;
            if may_promote
            {
                candidates = Some((candidates.map_or(virt, |(first, _)| first), virt));
            }
        }
    }
    // A window none of whose pages protect_page flagged cannot be promoted,
    // and is not walked.
    if let Some((first, last)) = candidates
    {
        // SAFETY: both pages lie in the piece, which is in the user half;
        // aso wraps aspace; no pt_lock is held, and the piece above has
        // ended.
        unsafe { aspace.promote_windows(first, last.wrapping_add(PAGE_BYTES), aso) };
    }
    Ok(())
}

/// The `SYS_MEM_PROTECT` error of a page's refusal (`protect_page`):
/// `InvalidAddress` for a page not mapped, `InsufficientRights` for one
/// whose grant refuses the flags, `InvalidArgument` when a large leaf cannot
/// be split.
#[cfg(not(test))]
fn protect_refused(e: &crate::mm::paging::PagingError) -> SyscallError
{
    use crate::mm::paging::PagingError;

    match e
    {
        PagingError::NotMapped => SyscallError::InvalidAddress,
        PagingError::NotGranted => SyscallError::InsufficientRights,
        PagingError::OutOfFrames => SyscallError::InvalidArgument,
    }
}

// Test stub.
#[cfg(test)]
pub fn sys_mem_protect(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

// ── SYS_ASPACE_HARVEST ────────────────────────────────────────────────────────

/// `SYS_ASPACE_HARVEST` (66): read and clear the accessed bit of each mapped
/// page of a range into a caller bitmap.
///
/// Arguments, return, and errors: `core/kernel/docs/syscalls.md`
/// § `SYS_ASPACE_HARVEST` (66); the accessed-bit model:
/// `core/kernel/docs/memory-internals.md` § Accessed Bits.
///
/// Restartable (core/kernel/docs/syscalls.md § Restartable Syscalls): the call
/// reads the bits, copies the bitmap out, and clears only the reported bits
/// once the copy has succeeded, so a fault on the copy finds nothing changed
/// and the call re-executes on resume.
#[cfg(not(test))]
pub fn sys_aspace_harvest(tf: UserFrame) -> Result<u64, crate::uaccess::RestartableError>
{
    use crate::cap::object::AddressSpaceObject;
    use crate::cap::slot::AsRights;
    use crate::syscall::current_tcb;
    use syscall::{HARVEST_SPLIT, MAX_HARVEST_PAGES};

    /// Bytes of the largest bitmap: one bit per page.
    const BITMAP_MAX: usize = MAX_HARVEST_PAGES.div_ceil(8) as usize;

    let aspace_idx = tf.arg(0);
    let virt_base = tf.arg(1);
    let pages = tf.arg(2);
    let bitmap_ptr = tf.arg(3);
    let flags = tf.arg(4);

    // ── Validation ────────────────────────────────────────────────────────────

    if pages > MAX_HARVEST_PAGES || flags & !HARVEST_SPLIT != 0
    {
        return Err(SyscallError::InvalidArgument.into());
    }
    let page_count = usize::try_from(pages).map_err(|_| SyscallError::InvalidArgument)?;
    // The range lies wholly in the user range, above `USER_VA_FLOOR`; the
    // walk covers the range clamped as data (`mm::user_page_range`).
    let (virt_base, virt_end) =
        crate::mm::user_page_range::<Target>(virt_base, page_count)?.bounds();
    // The page count the walk covers, from the clamped range: `page_count`
    // architecturally, and 0 on a path past a mispredicted range check. The
    // `MAX_HARVEST_PAGES` bound above is a branch, so the count is bounded
    // again as data: a walk past a mispredicted bound sets no bit past the
    // stack bitmap (core/kernel/docs/capability-internals.md
    // § Speculative-Execution Hardening).
    let page_count = crate::arch::nospec::mask_index(
        virt_end
            .wrapping_sub(virt_base)
            .checked_div(crate::mm::PAGE_SIZE as u64)
            .and_then(|pages| usize::try_from(pages).ok())
            .unwrap_or(0),
        BITMAP_MAX * 8 + 1,
    );
    let mut storage = [0u8; BITMAP_MAX];
    let Some(bitmap) = storage.get_mut(..page_count.div_ceil(8))
    else
    {
        return Err(SyscallError::InvalidArgument.into());
    };
    let bitmap_span = crate::mm::UserSpan::new(bitmap_ptr, bitmap.len())?;

    // ── Capability lookup ─────────────────────────────────────────────────────

    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability.into());
    }
    // SAFETY: tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability.into());
    }
    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let aspace_slot = unsafe { super::lookup_cap(caller_cspace, aspace_idx, AsRights::MAP) }?;
    let obj = aspace_slot.object.ok_or(SyscallError::InvalidCapability)?;
    let aso = obj.as_ptr().cast::<AddressSpaceObject>();
    // SAFETY: tag confirmed AddressSpace; aso is a valid AddressSpaceObject.
    let as_ptr = unsafe { (*aso).address_space };
    // SAFETY: as_ptr is the AddressSpace of the AddressSpaceObject
    // `aspace_slot` pins for the call.
    let aspace = unsafe { &*as_ptr };

    // ── Read, copy out, then clear ────────────────────────────────────────────

    // SAFETY: the range is in the user half (validated above) and `bitmap`
    // holds `page_count.div_ceil(8)` bytes.
    let accessed = unsafe { aspace.read_accessed(virt_base, page_count, bitmap) };
    // Nothing has changed yet, so a fault on the copy restarts the call
    // cleanly (core/kernel/docs/syscalls.md § Restartable Syscalls): it reaches
    // the dispatcher as a restartable fault.
    crate::uaccess::copy_to_user_restartable(bitmap_span, bitmap)?;
    // A split demotes each warm large leaf the clear reaches, so the next
    // harvest reads its pages one by one (core/kernel/docs/memory-internals.md
    // § Large Leaves).
    // SAFETY: aso is the AddressSpaceObject `aspace_slot` pins for the call.
    let split = (flags & HARVEST_SPLIT != 0).then(|| unsafe { &*aso });
    // SAFETY: as for read_accessed; `bitmap` is what it wrote; split wraps
    // aspace.
    unsafe { aspace.clear_accessed(virt_base, page_count, bitmap, split) };
    Ok(accessed)
}

// Test stub.
#[cfg(test)]
pub fn sys_aspace_harvest(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

// ── SYS_ASPACE_HOLD / SYS_ASPACE_RELEASE ──────────────────────────────────────

/// Resolve the `AddressSpace` capability `idx` of the calling thread, which
/// must carry `HOLD`: the caller, the pinned slot, and the space.
///
/// # Errors
/// `InvalidCapability` for no caller or a slot that names no `AddressSpace`,
/// `InsufficientRights` for a capability without `HOLD`.
#[cfg(not(test))]
fn lookup_hold_aspace(
    idx: u64,
) -> Result<
    (
        *mut crate::sched::thread::ThreadControlBlock,
        super::PinnedCap,
        *mut crate::mm::address_space::AddressSpace,
    ),
    SyscallError,
>
{
    use crate::cap::object::AddressSpaceObject;
    use crate::cap::slot::AsRights;
    use crate::syscall::current_tcb;

    // SAFETY: current_tcb() returns the current thread in syscall context.
    let caller = unsafe { current_tcb() };
    if caller.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller validated non-null; cspace is set at thread creation.
    let cspace = unsafe { (*caller).cspace };
    // SAFETY: cspace is the calling thread's; lookup_cap validates the index,
    // tag and rights, and pins the slot's object.
    let slot = unsafe { super::lookup_cap(cspace, idx, AsRights::HOLD) }?;
    let obj = slot.object.ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: tag confirmed AddressSpace; the slot pins the object for the
    // call.
    let aspace = unsafe { (*obj.as_ptr().cast::<AddressSpaceObject>()).address_space };
    if aspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    Ok((caller, slot, aspace))
}

/// `SYS_ASPACE_HOLD` (71): stop every thread of an address space without
/// cancelling any park, and defer every start of one, until
/// `SYS_ASPACE_RELEASE` (`crate::sched::hold::hold_space`).
///
/// Arguments, return, and errors: `core/kernel/docs/syscalls.md`
/// § `SYS_ASPACE_HOLD` (71).
#[cfg(not(test))]
pub fn sys_aspace_hold(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::sched::hold::{HoldOutcome, hold_space};

    let (caller, slot, aspace) = lookup_hold_aspace(tf.arg(0))?;
    // A thread cannot hold its own space: the hold would wait for itself.
    // SAFETY: caller is the running thread's valid TCB; address_space is
    // read-only after creation.
    if core::ptr::eq(aspace, unsafe { (*caller).address_space })
    {
        return Err(SyscallError::InvalidArgument);
    }
    // SAFETY: `slot` pins the space for the call, and it is not the caller's;
    // caller is the running thread; no lock is held.
    match unsafe { hold_space(aspace, caller) }
    {
        HoldOutcome::Held => Ok(0),
        HoldOutcome::Busy => Err(SyscallError::InvalidState),
        HoldOutcome::Cancelled =>
        {
            // The caller was killed or held while it waited, and the hold was
            // undone: leave the CPU now (the wait's preempt-disabled window
            // made the timer skip its reschedule). The pin goes first (the pin-before-park rule of
            // `PinnedCap`).
            drop(slot);
            // SAFETY: syscall context on a valid kernel stack, no lock held.
            unsafe { crate::sched::schedule(crate::sched::Requeue::IfRunnable) };
            Err(SyscallError::Interrupted)
        }
    }
}

/// `SYS_ASPACE_RELEASE` (72): end a hold of an address space, starting
/// exactly the threads it stopped (`crate::sched::hold::release_space`).
///
/// Arguments, return, and errors: `core/kernel/docs/syscalls.md`
/// § `SYS_ASPACE_RELEASE` (72).
#[cfg(not(test))]
pub fn sys_aspace_release(tf: UserFrame) -> Result<u64, SyscallError>
{
    let (_caller, _slot, aspace) = lookup_hold_aspace(tf.arg(0))?;
    // SAFETY: `_slot` pins the space for the call; no lock is held.
    if unsafe { crate::sched::hold::release_space(aspace) }
    {
        Ok(0)
    }
    else
    {
        Err(SyscallError::InvalidState)
    }
}

// ── SYS_MEMORY_SPLIT ───────────────────────────────────────────────────────────

/// `SYS_MEMORY_SPLIT` (33): carve a virgin tail off a Memory cap.
///
/// Arguments, semantics, return, and errors: `core/kernel/docs/syscalls.md`
/// § `SYS_MEMORY_SPLIT` (33). The bump bound is read with `retype::current_bump`.
#[cfg(not(test))]
pub fn sys_memory_split(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::derivation::{DERIVATION_LOCK, link_child};
    use crate::cap::object::{KernelObjectHeader, MemoryObject, ObjectType};
    use crate::cap::slot::{CapTag, MemRights, SlotId};
    use crate::syscall::current_tcb;

    let memory_handle = tf.arg(0);
    let memory_idx = syscall::cap_handle_index(memory_handle);
    let split_offset = tf.arg(1);
    // arg2 is reserved; ignore.

    // ── Validation ────────────────────────────────────────────────────────────

    if split_offset & 0xFFF != 0
    {
        return Err(SyscallError::InvalidArgument); // must be page-aligned
    }

    // ── Capability lookup ─────────────────────────────────────────────────────

    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let parent_slot = unsafe { super::lookup_cap(caller_cspace, memory_handle, MemRights::MAP) }?;
    let parent_obj_nn = parent_slot.object.ok_or(SyscallError::InvalidCapability)?;
    let parent_rights = parent_slot.rights;
    // SAFETY: caller_cspace validated non-null; id() reads discriminator.
    let cspace_id = unsafe { (*caller_cspace).id() };

    // The tail's slot is taken before the hold: taking it may grow the CSpace.
    // SAFETY: caller_cspace is the running thread's own CSpace, live while the
    // thread runs.
    let permit = unsafe { &*caller_cspace }.general_permit()?;

    // ── The object's write lock, taken before DERIVATION_LOCK ────────────────
    //
    // The checks that need the object alone, and the tail's body, are done
    // before the derivation hold, so no CPU that waits for DERIVATION_LOCK
    // waits for a holder of this object's lock or for the arena's
    // (`core/kernel/docs/capability-internals.md` § Global Derivation Lock).
    // SAFETY: lookup_cap checked the tag, and `parent_slot` pins the object
    // until this call returns.
    let parent_ref = unsafe { &*(parent_obj_nn.as_ptr().cast::<MemoryObject>()) };
    parent_ref.write_lock();
    let halves = tail_split_at(parent_ref, split_offset).inspect_err(|_| {
        parent_ref.write_unlock();
    })?;

    // The caller's CSpace, which receives the tail's slot, funds its body from
    // its arena (core/kernel/docs/capability-internals.md § Body Arena); the
    // dealloc returns the chunk there.
    // SAFETY: caller_cspace is the running thread's own CSpace, live while the
    // thread runs.
    let tail_ptr = unsafe { crate::cap::object::arena_of(caller_cspace) }
        .and_then(|funder| {
            funder.alloc_body(MemoryObject {
                header: KernelObjectHeader::new(ObjectType::Memory),
                base: halves.base,
                size: halves.size,
                available_bytes: core::sync::atomic::AtomicU64::new(halves.available),
                // The parent owns the range until the split is certain, so a
                // tail freed on a refusal returns nothing to the buddy.
                owns_memory: core::sync::atomic::AtomicBool::new(false),
                allocator: crate::cap::retype::RetypeAllocator::new_inline(),
                lock: core::sync::atomic::AtomicU32::new(0),
                slot_count: core::sync::atomic::AtomicU32::new(0),
            })
        })
        .inspect_err(|_| parent_ref.write_unlock())?;

    DERIVATION_LOCK.write_lock();
    // Check under the lock that the slot still holds what `lookup_cap` found
    // (`core/kernel/docs/capability-internals.md` § Global Derivation Lock),
    // and refuse an object another capability slot names (a derivation, a
    // copy, or a slot that shares it unlinked): shrinking it in place would
    // shrink what that slot names too. The count is exact under
    // DERIVATION_LOCK.
    // SAFETY: caller_cspace validated non-null; DERIVATION_LOCK held.
    let allowed = unsafe {
        super::cap::revalidate_src_under_lock(caller_cspace, memory_handle, parent_obj_nn)
    }
    .and_then(|()| {
        if parent_ref.named_by_one_slot()
        {
            Ok(())
        }
        else
        {
            Err(SyscallError::InvalidArgument)
        }
    });
    if let Err(e) = allowed
    {
        DERIVATION_LOCK.write_unlock();
        parent_ref.write_unlock();
        // SAFETY: the tail's one reference, which only this call knows; no
        // lock is held.
        unsafe { crate::cap::object::release_ref(tail_ptr) };
        return Err(e);
    }

    // The tail inherits the parent's ownership flag, so the two halves together
    // carry the original range's `owns_memory` accounting (the buddy is
    // sealed after handoff; see `core/kernel/src/mm/buddy.rs`).
    // SAFETY: the body was minted above with its header at offset 0, and only
    // this call knows it.
    let tail_ref = unsafe { &*(tail_ptr.as_ptr().cast::<MemoryObject>()) };
    tail_ref.owns_memory.store(
        parent_ref
            .owns_memory
            .load(core::sync::atomic::Ordering::Acquire),
        core::sync::atomic::Ordering::Release,
    );

    let tail = permit.fill(CapTag::Memory, parent_rights, 0, tail_ptr);
    let tail_id = SlotId::current(cspace_id, tail.index);

    // ── Wire derivation: tail becomes a sibling of parent under parent's parent ──

    // SAFETY: DERIVATION_LOCK held; memory_idx within CSpace bounds.
    let parent_deriv_parent = unsafe {
        (*caller_cspace)
            .slot(memory_idx)
            .and_then(|s| s.deriv_parent.get())
    };
    if let Some(grandparent) = parent_deriv_parent
    {
        // SAFETY: DERIVATION_LOCK held; the grandparent link was read from
        // the checked parent and the tail was inserted under this hold. A
        // grandparent whose CSpace has since unregistered is a dead link
        // (see `truncate_dead_link`); the tail then stays a root.
        let _ = unsafe { link_child(grandparent, tail_id) };
    }
    // If the parent was a derivation root, the tail is also a root: no
    // parent edge needed.

    // ── Mutate parent in place ────────────────────────────────────────────────
    //
    // Shrink size; debit from `available_bytes` what the tail was given, 0
    // for an object minted without `Retype`.
    // The parent's allocator state and slot identity stay intact, and no
    // other slot names it (refused above). Live retypes against the
    // parent (`ancestor` pointers) continue to refer to the same
    // `KernelObjectHeader` — no re-ancestoring required.
    //
    // SAFETY: write_lock held; this is the only mutator of `parent_ref.size`.
    // No reference is created from the raw pointer; the write goes directly
    // through `parent_obj_nn` (a NonNull obtained from the cap slot).
    unsafe {
        let parent_mut = parent_obj_nn.as_ptr().cast::<MemoryObject>();
        (*parent_mut).size = split_offset;
    }
    parent_ref
        .available_bytes
        .fetch_sub(halves.available, core::sync::atomic::Ordering::AcqRel);

    DERIVATION_LOCK.write_unlock();
    parent_ref.write_unlock();

    Ok(tail.handle())
}

/// The tail a split takes off a Memory object.
#[cfg_attr(test, derive(Debug))]
struct Tail
{
    /// Physical address of its first byte.
    base: u64,
    /// Its length in bytes.
    size: u64,
    /// The bytes of the object's ledger that go to it.
    available: u64,
}

/// The tail that a split of `memory` at `split_offset` takes, for a caller
/// that holds `memory`'s write lock across this read and the split.
///
/// # Errors
/// `InvalidArgument` unless both halves are at least a page and the tail lies
/// wholly above what `memory` has been retyped into.
fn tail_split_at(
    memory: &crate::cap::object::MemoryObject,
    split_offset: u64,
) -> Result<Tail, SyscallError>
{
    use crate::cap::retype;

    let page_size = crate::mm::PAGE_SIZE as u64;
    // split_offset must be strictly within (0, size) with at least one page
    // on each side. The tail's base lies inside the parent's range, which
    // cannot pass the end of the address space; the check refuses a base that
    // would rather than wrap it.
    let (size, base) = memory
        .size
        .checked_sub(split_offset)
        .filter(|&rest| split_offset >= page_size && rest >= page_size)
        .zip(memory.base.checked_add(split_offset))
        .ok_or(SyscallError::InvalidArgument)?;
    // Live retypes against the parent occupy `[0, bump_offset)`. The split
    // point must sit at or above the next page boundary so the carved tail
    // is virgin.
    let taken = retype::current_bump(memory)
        .div_ceil(page_size)
        .saturating_mul(page_size);
    if split_offset < taken
    {
        return Err(SyscallError::InvalidArgument);
    }
    Ok(Tail {
        base,
        size,
        // The tail lies wholly above the cursor, so its bytes are all
        // available in the parent.
        available: retype::virgin_tail_available(memory, size),
    })
}

// Test stub.
#[cfg(test)]
pub fn sys_memory_split(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

// ── SYS_MEMORY_MERGE ───────────────────────────────────────────────────────────

/// `SYS_MEMORY_MERGE` (50): absorb a virgin tail Memory cap back into its parent.
///
/// Inverse of [`sys_memory_split`]. Arguments, return, preconditions, and errors:
/// `core/kernel/docs/syscalls.md` § `SYS_MEMORY_MERGE` (50).
#[cfg(not(test))]
pub fn sys_memory_merge(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::derivation::DERIVATION_LOCK;
    use crate::cap::object::MemoryObject;
    use crate::cap::slot::MemRights;
    use crate::syscall::current_tcb;

    let parent_handle = tf.arg(0);
    let tail_handle = tf.arg(1);
    let parent_idx = syscall::cap_handle_index(parent_handle);
    let tail_idx = syscall::cap_handle_index(tail_handle);
    // arg2 reserved.

    if parent_idx == tail_idx
    {
        return Err(SyscallError::InvalidArgument);
    }

    // ── Capability lookup ─────────────────────────────────────────────────────

    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let parent_slot = unsafe { super::lookup_cap(caller_cspace, parent_handle, MemRights::MAP) }?;
    let parent_obj_nn = parent_slot.object.ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let tail_slot = unsafe { super::lookup_cap(caller_cspace, tail_handle, MemRights::MAP) }?;
    let tail_obj_nn = tail_slot.object.ok_or(SyscallError::InvalidCapability)?;

    if parent_obj_nn == tail_obj_nn
    {
        return Err(SyscallError::InvalidArgument);
    }
    if parent_slot.rights != tail_slot.rights
    {
        return Err(SyscallError::InvalidArgument);
    }

    // ── The two objects' write locks, taken before DERIVATION_LOCK ──────────
    //
    // Two merges of the same pair in opposite roles would deadlock without
    // the pointer order. The checks that need the objects alone are done
    // before the derivation hold
    // (`core/kernel/docs/scheduling-internals.md` § Lock Hierarchy).
    // SAFETY: lookup_cap checked the tag, and `parent_slot` pins the object
    // until this call returns.
    let parent_ref = unsafe { &*(parent_obj_nn.as_ptr().cast::<MemoryObject>()) };
    // SAFETY: as for parent_ref, with `tail_slot`.
    let tail_ref = unsafe { &*(tail_obj_nn.as_ptr().cast::<MemoryObject>()) };
    let (lock_first, lock_second) = if core::ptr::from_ref(parent_ref)
        < core::ptr::from_ref(tail_ref)
    {
        (parent_ref, tail_ref)
    }
    else
    {
        (tail_ref, parent_ref)
    };
    lock_first.write_lock();
    lock_second.write_lock();
    let release_objects = || {
        lock_second.write_unlock();
        lock_first.write_unlock();
    };
    let merged_size = merged_size(parent_ref, tail_ref).inspect_err(|_| release_objects())?;

    DERIVATION_LOCK.write_lock();
    // SAFETY: caller_cspace is the running thread's own CSpace; DERIVATION_LOCK
    // held.
    let consumed = unsafe {
        unlink_merged_tail(
            caller_cspace,
            (parent_handle, parent_obj_nn),
            (tail_handle, tail_obj_nn),
        )
    };
    let tail_index = match consumed
    {
        Ok(index) => index,
        Err(e) =>
        {
            DERIVATION_LOCK.write_unlock();
            release_objects();
            return Err(e);
        }
    };

    // ── Mutate parent in place: grow size, take the tail's ledger. A retype
    //    that pinned the tail before this call then finds nothing to carve. ──
    // SAFETY: parent's write_lock held; this is the only mutator of size.
    unsafe {
        let parent_mut = parent_obj_nn.as_ptr().cast::<MemoryObject>();
        (*parent_mut).size = merged_size;
    }
    crate::cap::retype::absorb_tail_ledger(parent_ref, tail_ref);

    // ── Consume tail: clear owns_memory (parent now owns the merged range)
    //    and release the tail's slot. ──────────────────────────────────────────
    // tail's write_lock held; this is the only mutator.
    tail_ref
        .owns_memory
        .store(false, core::sync::atomic::Ordering::Release);

    // SAFETY: caller_cspace is the running thread's own CSpace, live while the
    // thread runs; DERIVATION_LOCK is held.
    unsafe { (*caller_cspace).free_slot(tail_index.get()) };

    DERIVATION_LOCK.write_unlock();
    // Drop both write locks before releasing the tail's reference (the
    // release can free the tail, which takes other locks).
    release_objects();

    // Release the reference the freed tail slot held. `tail_slot` still pins
    // the tail, so the free happens when that pin drops; owns_memory was
    // cleared above, so the free does not return the merged range to the
    // buddy allocator (the parent now covers it).
    // SAFETY: tail_obj_nn is the object the freed slot referenced, live
    // until this release; that reference is released exactly once, here;
    // syscall context with no lock held.
    unsafe { crate::cap::object::release_ref(tail_obj_nn) };

    Ok(0)
}

/// The size of `parent` with `tail` merged into it, for a caller that holds
/// both objects' write locks across this read and the merge.
///
/// # Errors
/// `InvalidArgument` unless `tail` starts where `parent` ends, the two agree
/// on `owns_memory`, and `tail` is virgin: nothing retyped from it, and the
/// `available_bytes` a split of `parent` would give it, which also refuses a
/// retypable object merged with one minted without `Retype`.
fn merged_size(
    parent: &crate::cap::object::MemoryObject,
    tail: &crate::cap::object::MemoryObject,
) -> Result<u64, SyscallError>
{
    use crate::cap::retype;
    use core::sync::atomic::Ordering::Acquire;

    if parent.base.checked_add(parent.size) != Some(tail.base)
        || parent.owns_memory.load(Acquire) != tail.owns_memory.load(Acquire)
        || retype::current_bump(tail) != 0
        || tail.available_bytes.load(Acquire) != retype::virgin_tail_available(parent, tail.size)
    {
        return Err(SyscallError::InvalidArgument);
    }
    // The merged size cannot overflow once the two are contiguous, since the
    // tail's range ends inside the address space; the check refuses a size
    // that would rather than wrap it.
    parent
        .size
        .checked_add(tail.size)
        .ok_or(SyscallError::InvalidArgument)
}

/// Check that `cspace`'s slots `parent` and `tail`, each a handle and the
/// object `lookup_cap` found there, may be merged, and take the tail out of
/// the derivation tree. Returns the index of the tail's slot, which the caller
/// frees.
///
/// Each object must be named by its slot alone: growing the parent would grow
/// what another slot naming it reaches, and consuming the tail would leave
/// another slot naming it on a range the parent then owns.
///
/// # Errors
/// `InvalidCapability` when either slot no longer holds its object;
/// `InvalidArgument` when another slot names either object or the two are not
/// siblings in the derivation tree. Nothing has changed.
///
/// # Safety
/// `cspace` is a live `CSpace`; the caller holds `DERIVATION_LOCK`.
#[cfg(not(test))]
unsafe fn unlink_merged_tail(
    cspace: *mut crate::cap::cspace::CSpace,
    parent: (
        u64,
        core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
    ),
    tail: (
        u64,
        core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
    ),
) -> Result<core::num::NonZeroU32, SyscallError>
{
    use crate::cap::object::MemoryObject;

    // SAFETY: caller contract.
    let slots = unsafe { &*cspace };
    let mut links = [None; 2];
    for (link, (handle, object)) in links.iter_mut().zip([parent, tail])
    {
        // SAFETY: caller contract.
        unsafe { super::cap::revalidate_src_under_lock(cspace, handle, object) }?;
        // SAFETY: the slot holds the object, a Memory object (lookup_cap
        // checked the tag), so it is live for the rest of the hold.
        if !unsafe { object.cast::<MemoryObject>().as_ref() }.named_by_one_slot()
        {
            return Err(SyscallError::InvalidArgument);
        }
        *link = slots
            .slot(syscall::cap_handle_index(handle))
            .ok_or(SyscallError::InvalidCapability)?
            .deriv_parent
            .get();
    }
    let [parent_link, tail_link] = links;
    if parent_link != tail_link
    {
        return Err(SyscallError::InvalidArgument);
    }
    let (tail_index, _) = slots
        .live_slot(tail.0)
        .ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: DERIVATION_LOCK held (contract); the slot was checked above.
    unsafe {
        crate::cap::derivation::unlink_node(crate::cap::slot::SlotId::current(
            slots.id(),
            tail_index,
        ));
    }
    Ok(tail_index)
}

// Test stub.
#[cfg(test)]
pub fn sys_memory_merge(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

// ── SYS_MEMORY_ZERO, SYS_MEMORY_WRITE and SYS_MEMORY_COPY ────────────────────

/// Pages one batch of a direct-map store (`SYS_MEMORY_ZERO`,
/// `SYS_MEMORY_WRITE`) covers: the kernel's clear batch
/// (`cap::retype::CLEAR_BATCH_PAGES`), so a call masks interrupts for one
/// batch's stores at a time, a zero no longer than a free's clear does.
const STORE_BATCH_PAGES: usize = crate::cap::retype::CLEAR_BATCH_PAGES;

// A store batch's frame pins (`FramePins`) stay within one mapping batch, so
// they open no interrupt window under the locks the batch holds.
const _: () = assert!(STORE_BATCH_PAGES as u64 <= MAPPING_BATCH_PAGES);

/// Pages the next batch of a direct-map store covers with `remaining` pages
/// of the request left: a whole batch, or the rest when it is shorter.
fn store_batch_pages(remaining: usize) -> usize
{
    remaining.min(STORE_BATCH_PAGES)
}

/// A batch of a direct-map store that did not complete: the whole pages it
/// stored from its first before it failed, none when its checks failed, and
/// the error.
struct BatchFailure<E>
{
    /// Whole pages stored, from the batch's first, before the failure.
    stored: usize,
    /// What the entry returns when it stored no page.
    error: E,
}

impl<E: From<SyscallError>> From<SyscallError> for BatchFailure<E>
{
    /// A batch whose checks failed: it stored nothing.
    fn from(error: SyscallError) -> Self
    {
        Self {
            stored: 0,
            error: error.into(),
        }
    }
}

/// The batch loop of one entry of a direct-map store of `page_count` pages,
/// nonzero.
///
/// `batch(done, pages)` stores the `pages` pages from page `done` of the
/// entry's range, a whole batch or the rest of the range; `stop()`, called
/// only between two batches, says whether the entry ends now. Returns
/// [`Pieces::Done`] once every page is stored, and [`Pieces::Stopped`] with
/// the pages stored from the range's first when `stop` ended the entry, or
/// when a batch failed after the entry stored at least one page, the failed
/// batch counting the whole pages it stored: the call is continued at the
/// first page not stored, where the next entry meets the failure as its first
/// batch. `stop` is consulted only between batches, so an entry stores at
/// least one batch unless that batch fails.
///
/// # Errors
/// The error of a batch that failed before the entry stored any page.
fn store_run<E>(
    page_count: usize,
    mut batch: impl FnMut(usize, usize) -> Result<(), BatchFailure<E>>,
    mut stop: impl FnMut() -> bool,
) -> Result<Pieces, E>
{
    let mut done: usize = 0;
    loop
    {
        // `done` stays below `page_count` here, so the batch covers a page
        // at least, and the sums below stay at most `page_count`.
        let pages = store_batch_pages(page_count.saturating_sub(done));
        if let Err(failure) = batch(done, pages)
        {
            // A batch stores no more than its own pages.
            done = done.saturating_add(failure.stored.min(pages));
            return if done == 0
            {
                Err(failure.error)
            }
            else if done >= page_count
            {
                // The failed batch stored its pages before it failed.
                Ok(Pieces::Done)
            }
            else
            {
                Ok(Pieces::Stopped(done))
            };
        }
        done = done.saturating_add(pages);
        if done >= page_count
        {
            return Ok(Pieces::Done);
        }
        if stop()
        {
            return Ok(Pieces::Stopped(done));
        }
    }
}

/// The physical span `[start, end)` of pages
/// `[offset_pages, offset_pages + page_count)` of a region at `base`, or
/// `None` when a bound overflows.
fn phys_span(base: u64, offset_pages: usize, page_count: usize) -> Option<(u64, u64)>
{
    let page = crate::mm::PAGE_SIZE as u64;
    let start = base.checked_add((offset_pages as u64).checked_mul(page)?)?;
    let end = start.checked_add((page_count as u64).checked_mul(page)?)?;
    Some((start, end))
}

/// The check `SYS_MEMORY_COPY` makes of its two whole ranges, given as
/// physical spans, before its first batch: `InvalidAddress` when the source
/// does not lie wholly below `ram_top`, the top of RAM, since the direct map
/// the copy reads through does not reach a frame above it (a read-only Memory
/// capability over firmware memory can lie there); then `InvalidArgument`
/// when the two spans share a frame, so that each destination page receives
/// its source page as it stood before the call wrote any.
///
/// # Errors
/// As above.
fn copy_spans_check(src: (u64, u64), dst: (u64, u64), ram_top: u64) -> Result<(), SyscallError>
{
    if src.1 > ram_top
    {
        return Err(SyscallError::InvalidAddress);
    }
    if src.0 < dst.1 && dst.0 < src.1
    {
        return Err(SyscallError::InvalidArgument);
    }
    Ok(())
}

/// The two objects of a `SYS_MEMORY_COPY` batch, each with its address, in
/// the order their read locks are taken: ascending address, the order
/// `sys_memory_merge` takes its two write locks
/// (core/kernel/docs/scheduling-internals.md § Lock Hierarchy), and the one
/// object alone when both are the same, whose lock is taken once.
fn read_lock_order<T>(a: (usize, T), b: (usize, T)) -> (T, Option<T>)
{
    match a.0.cmp(&b.0)
    {
        core::cmp::Ordering::Equal => (a.1, None),
        core::cmp::Ordering::Less => (a.1, Some(b.1)),
        core::cmp::Ordering::Greater => (b.1, Some(a.1)),
    }
}

/// The body of one entry that `SYS_MEMORY_ZERO` and `SYS_MEMORY_WRITE`
/// share: resolve `memory_idx` with Map and Write, check that pages
/// `[offset_pages, offset_pages + page_count)` lie inside the region's
/// current size, so a range past its end stores nothing, then store them in
/// batches of [`STORE_BATCH_PAGES`] ([`store_run`]), each checked and
/// committed on its own ([`store_batch`]), with no lock and no frame pin held
/// from one batch to the next. Between two batches the entry opens an
/// interrupt window (`cap::object::interrupt_window`) and then ends, for the
/// caller to continue, when `long_call::end_after_batch` says the return work
/// wants it (core/kernel/docs/syscalls.md § Continued Syscalls). The bits are
/// read only between batches, so every entry stores at least one batch unless
/// that batch fails, and a caller that is always outranked still advances. A
/// later batch that fails also ends the entry at the pages stored so far, and
/// the next entry, starting at that batch, reports the error.
///
/// `prepare(done, pages)` runs first for the batch of `pages` pages from page
/// `done` of the range, with no lock held, before [`store_batch`] takes the
/// object's read lock: what a batch must do under a lock that no Memory
/// object's lock may hold (the caller's `pt_lock`, which `SYS_MEMORY_WRITE`'s
/// source walk takes) goes there. `store(done, dst, len, prepared)` then
/// stores the batch, as [`store_batch`] gives its store `dst` and `len`, with
/// what `prepare` returned; a batch that [`store_batch`] refuses drops it.
///
/// # Errors
/// `InvalidArgument` (`page_count` zero, or the range overflows or lies past
/// the region's end), `InvalidCapability`, `InsufficientRights` (the cap
/// lacks Map or Write), and the error of a first batch that stored nothing.
#[cfg(not(test))]
fn store_pages<E: From<SyscallError>, P>(
    memory_idx: u64,
    offset_pages: usize,
    page_count: usize,
    mut prepare: impl FnMut(usize, usize) -> P,
    mut store: impl FnMut(usize, *mut u8, usize, P) -> Result<(), BatchFailure<E>>,
) -> Result<Pieces, E>
{
    use crate::cap::slot::MemRights;

    if page_count == 0
    {
        return Err(SyscallError::InvalidArgument.into());
    }
    let caller_cspace = caller_cspace()?;

    // A store is what a writable mapping and stores through it could do: Map
    // and Write, as SYS_MEM_MAP asks of a writable mapping.
    // SAFETY: caller_cspace is the caller's CSpace, validated; syscall
    // context with no lock held.
    let target = unsafe {
        resolve_pages(
            caller_cspace,
            memory_idx,
            MemRights::MAP | MemRights::WRITE,
            offset_pages,
            page_count,
        )
    }?;

    let batch = |done: usize, pages: usize| {
        // `done` plus `offset_pages` passed the checks above, so the sum
        // does not saturate.
        let first = offset_pages.saturating_add(done);
        let prepared = prepare(done, pages);
        // SAFETY: caller_cspace is the caller's CSpace, validated above;
        // target.get() is the object target.pin pins; no lock is held.
        unsafe {
            store_batch(
                caller_cspace,
                memory_idx,
                &target.pin,
                target.get(),
                first,
                pages,
                |dst, len| store(done, dst, len, prepared),
            )
        }
    };
    store_run(page_count, batch, super::long_call::stops_after_batch)
}

/// The caller's `CSpace`, non-null.
///
/// # Errors
/// `InvalidCapability` when the current thread or its `CSpace` is unset.
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "every SYS_MEM_MAP and direct-map call reads it; out of line, each pays a call for \
              two loads and two tests"
)]
#[inline(always)]
fn caller_cspace() -> Result<*mut crate::cap::cspace::CSpace, SyscallError>
{
    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let tcb = unsafe { crate::syscall::current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*tcb).cspace };
    if caller_cspace.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    Ok(caller_cspace)
}

/// A Memory capability that a direct-map call resolved once for its whole
/// range ([`resolve_pages`]), pinned for the call. It drops with no lock
/// held, as its pin does.
#[cfg(not(test))]
struct PinnedMemory
{
    /// The handle the call names the capability by.
    handle: u64,
    /// The handle's pin, which keeps the object alive until the call ends.
    pin: super::PinnedCap,
    /// The Memory object `pin` names.
    memory: core::ptr::NonNull<crate::cap::object::MemoryObject>,
}

#[cfg(not(test))]
impl PinnedMemory
{
    /// The pinned Memory object.
    fn get(&self) -> &crate::cap::object::MemoryObject
    {
        // SAFETY: `memory` is the object `pin` names, whose tag the lookup
        // confirmed Memory (resolve_pages), and `pin` keeps it live while
        // `self` is.
        unsafe { self.memory.as_ref() }
    }
}

/// Resolve `handle` in `cspace` to a Memory capability holding `rights`, and
/// check, under the object's read lock, that pages
/// `[offset_pages, offset_pages + page_count)` lie inside the region's
/// current size: a direct-map call's check of its whole range, so a request
/// past the region's end stores nothing.
///
/// # Errors
/// `InvalidCapability`, `InsufficientRights` (the cap lacks `rights`), and
/// `InvalidArgument` (the range overflows or lies past the region's end).
///
/// # Safety
/// `cspace` is the caller's `CSpace`, non-null. Syscall context with no lock
/// held.
#[cfg(not(test))]
unsafe fn resolve_pages(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
    rights: crate::cap::slot::MemRights,
    offset_pages: usize,
    page_count: usize,
) -> Result<PinnedMemory, SyscallError>
{
    use crate::mm::PAGE_SIZE;

    // SAFETY: cspace is the caller's CSpace (contract); lookup_cap checks tag
    // and rights.
    let pin = unsafe { super::lookup_cap(cspace, handle, rights) }?;
    let object = pin.object.ok_or(SyscallError::InvalidCapability)?;
    let target = PinnedMemory {
        handle,
        pin,
        memory: object.cast(),
    };
    let memory = target.get();

    // The whole range lies inside the cap's current size.
    let byte_offset = offset_pages
        .checked_mul(PAGE_SIZE)
        .ok_or(SyscallError::InvalidArgument)? as u64;
    let byte_len = page_count
        .checked_mul(PAGE_SIZE)
        .ok_or(SyscallError::InvalidArgument)? as u64;
    let byte_end = byte_offset
        .checked_add(byte_len)
        .ok_or(SyscallError::InvalidArgument)?;
    {
        let _size_guard = crate::cap::object::MemoryReadGuard::acquire(memory);
        if byte_end > memory.size
        {
            return Err(SyscallError::InvalidArgument);
        }
    }
    Ok(target)
}

/// `SYS_MEMORY_ZERO` (79): zero pages of a Memory cap through the kernel's
/// direct map.
///
/// Arguments, return, and errors: `core/kernel/docs/syscalls.md`
/// § `SYS_MEMORY_ZERO` (79). The batches and the end of an entry are
/// [`store_pages`]'s; a stopped entry is continued with `offset_pages`
/// and `page_count` advanced past the pages it zeroed.
#[cfg(not(test))]
pub fn sys_memory_zero(tf: UserFrame) -> Result<Progress, SyscallError>
{
    let offset_pages = tf.arg(1) as usize;
    let page_count = tf.arg(2) as usize;
    let end = store_pages::<SyscallError, ()>(
        tf.arg(0),
        offset_pages,
        page_count,
        |_, _| (),
        |_, dst, len, ()| {
            // SAFETY: dst is valid for len bytes of writes and holds no kernel
            // object while the batch stores (store_batch's contract).
            unsafe { core::ptr::write_bytes(dst, 0, len) };
            Ok(())
        },
    )?;
    Ok(match end
    {
        Pieces::Done => Progress::Done,
        Pieces::Stopped(done) =>
        {
            Progress::Continued(tf.continue_call(&zero_rest(offset_pages, page_count, done)))
        }
    })
}

/// The argument rewrites that continue `SYS_MEMORY_ZERO` past the `done`
/// pages an entry zeroed from page `offset_pages` of a `page_count`-page
/// range: `offset_pages` (argument 1) and `page_count` (argument 2), as
/// core/kernel/docs/syscalls.md § Continued Syscalls lists them. `done` is
/// below `page_count`, of a range the checks admitted, so neither wraps.
fn zero_rest(offset_pages: usize, page_count: usize, done: usize) -> [(usize, u64); 2]
{
    [
        (1, offset_pages.wrapping_add(done) as u64),
        (2, page_count.wrapping_sub(done) as u64),
    ]
}

/// The argument rewrites that continue `SYS_MEMORY_WRITE` past the `done`
/// pages an entry wrote: those of [`zero_rest`], and `src_va` (argument 3)
/// advanced from `src_base` by the same pages.
fn write_rest(
    offset_pages: usize,
    page_count: usize,
    src_base: u64,
    done: usize,
) -> [(usize, u64); 3]
{
    let [offset, count] = zero_rest(offset_pages, page_count, done);
    [offset, count, (3, advanced(src_base, done))]
}

/// The argument rewrites that continue `SYS_MEMORY_COPY` past the `done`
/// pages an entry copied: `dst_offset` (argument 1), `page_count` (argument
/// 2) and `src_offset` (argument 4), each in a range the checks admitted.
fn copy_rest(
    dst_offset: usize,
    page_count: usize,
    src_offset: usize,
    done: usize,
) -> [(usize, u64); 3]
{
    let [dst, count] = zero_rest(dst_offset, page_count, done);
    [dst, count, (4, src_offset.wrapping_add(done) as u64)]
}

/// `SYS_MEMORY_WRITE` (83): copy pages of the caller's memory into pages of a
/// Memory cap through the kernel's direct map.
///
/// Arguments, return, and errors: `core/kernel/docs/syscalls.md`
/// § `SYS_MEMORY_WRITE` (83). The source range is checked whole first, so a
/// source outside the user range, or not page-aligned, stores nothing. The
/// batches and the end of an entry are [`store_pages`]'s; a stopped entry is
/// continued with `offset_pages`, `page_count` and `src_va` advanced past
/// the pages it wrote. Each batch first translates its source pages through
/// the caller's page tables and pins their frames under the caller's
/// `pt_lock` ([`AddressSpace::pin_source_frames`]), with no lock of the
/// destination held, so no `pt_lock` is ever taken under a Memory object's
/// lock; then, under the destination's read lock, it copies the pinned frames,
/// in ascending order, from the direct map into the destination's, so no user
/// access runs in the batch and no device memory is read. A source page that stops the walk ends the entry at the whole pages
/// stored before it when the entry stored at least one, so that the next entry
/// meets it as its first page. On an entry's first page, a page no leaf maps
/// readable is the restartable copy's fault at that page
/// ([`crate::uaccess::RestartableError::Faulted`]), before the entry writes a
/// register, and the re-executed entry reads the page again
/// (docs/fault-handling.md § Kernel Copies); device memory, a frame at or above
/// the top of RAM, and a saturated frame count fail the call.
///
/// [`AddressSpace::pin_source_frames`]: crate::mm::address_space::AddressSpace::pin_source_frames
#[cfg(not(test))]
pub fn sys_memory_write(tf: UserFrame) -> Result<Progress, crate::uaccess::RestartableError>
{
    use crate::mm::PAGE_SIZE;
    use crate::mm::address_space::SourceStop;
    use crate::mm::user_span::Caller;
    use crate::syscall::current_tcb;

    let memory_idx = tf.arg(0);
    let offset_pages = tf.arg(1) as usize;
    let page_count = tf.arg(2) as usize;
    // A zero count is refused before the source is judged, as SYS_MEMORY_ZERO
    // refuses it first.
    if page_count == 0
    {
        return Err(SyscallError::InvalidArgument.into());
    }
    // The source lies wholly in the user range, page-aligned, above
    // `USER_VA_FLOOR`; the walks read the range clamped as data
    // (`mm::user_page_range`), which a path past a mispredicted check sees
    // empty, at user address 0.
    let src = crate::mm::user_page_range::<Caller>(tf.arg(3), page_count)?;
    // SAFETY: current_tcb() returns the current thread; syscall context
    // ensures it is set.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidAddress.into());
    }
    // SAFETY: tcb validated non-null; address_space is set at creation and
    // read-only after it.
    let aspace_ptr = unsafe { (*tcb).address_space };
    if aspace_ptr.is_null()
    {
        return Err(SyscallError::InvalidAddress.into());
    }
    // SAFETY: aspace_ptr is the caller's own address space, non-null, which
    // stays allocated while its thread runs in it, for the whole call.
    let aspace = unsafe { &*aspace_ptr };

    // Page `done` of the source: inside the checked range, so neither the
    // product nor the sum wraps.
    let source = |done: usize| {
        src.base()
            .wrapping_add((done as u64).wrapping_mul(PAGE_SIZE as u64))
    };
    let pin = |done: usize, pages: usize| {
        let mut pins = SourcePins::new();
        let batch = src.part(done.wrapping_mul(PAGE_SIZE), pages.wrapping_mul(PAGE_SIZE));
        let Some(batch) = batch
        else
        {
            // A batch lies in the source architecturally. Past a mispredicted
            // check the source is empty, and so is its part.
            return (pins, Err((0, SourceStop::NotRam)));
        };
        // SAFETY: aspace is the caller's and stays allocated for the call
        // (above); the batch holds no lock yet (store_pages runs this before
        // store_batch), so no pt_lock and no lock a shootdown IPI's handler
        // takes, and no Memory object's lock, under which no pt_lock is taken;
        // the pin closure takes no lock.
        let walked = unsafe { aspace.pin_source_frames(batch, |phys| pins.push(phys)) };
        (pins, walked)
    };
    let end = store_pages(
        memory_idx,
        offset_pages,
        page_count,
        pin,
        |done, dst, len, (pins, walked)| {
            let batch_va = source(done);
            // At most the span's pages: the span store_batch gives is the
            // batch's, which the pins were taken for, and a span clamped as
            // data is written no further than its length.
            let pages = len / PAGE_SIZE;
            for (index, &phys) in pins.frames().iter().take(pages).enumerate()
            {
                // Page `index` of the batch: below `pages`, so the offset stays in
                // the destination span.
                let to = dst.wrapping_add(index.wrapping_mul(PAGE_SIZE));
                let from = crate::mm::paging::phys_to_virt(phys) as *const u8;
                // SAFETY: `from` is the direct-map alias of a write-back frame
                // below the top of RAM (memory_write_source_check), which the
                // direct map covers and the pin keeps from being carved or
                // freed until it drops (pin_source_frames); `to` is
                // PAGE_SIZE writable bytes of the destination span (store_batch's
                // contract). The two are the same frame or share no byte, both
                // being whole frames, and copy_once admits both, and a user
                // thread's writes of either frame meanwhile.
                unsafe { crate::arch::current::cpu::copy_once(to, from, PAGE_SIZE) };
            }
            drop(pins);
            walked.map_err(|(stored, stop)| BatchFailure {
                stored,
                error: source_stop_error(stop, batch_va, stored),
            })
        },
    )?;
    Ok(match end
    {
        Pieces::Done => Progress::Done,
        Pieces::Stopped(done) => Progress::Continued(tf.continue_call(&write_rest(
            offset_pages,
            page_count,
            src.base(),
            done,
        ))),
    })
}

/// What a batch of `SYS_MEMORY_WRITE` whose source walk from `src` stopped
/// at page `stored` for `stop` returns when the entry stored no page: the
/// restartable copy's fault at that page, a read, for a page no leaf maps
/// readable; `InvalidAddress` for device memory or a frame past the top of
/// RAM; `OutOfMemory` for a saturated frame count.
#[cfg(not(test))]
fn source_stop_error(
    stop: crate::mm::address_space::SourceStop,
    src: u64,
    stored: usize,
) -> crate::uaccess::RestartableError
{
    use crate::mm::address_space::SourceStop;
    match stop
    {
        SourceStop::Fault =>
        {
            crate::uaccess::RestartableError::Faulted(crate::uaccess::UserCopyFault {
                // Page `stored` of the batch, inside the checked source range.
                va: src.wrapping_add((stored as u64).wrapping_mul(crate::mm::PAGE_SIZE as u64)),
                write: false,
            })
        }
        SourceStop::NotRam => SyscallError::InvalidAddress.into(),
        SourceStop::Saturated => SyscallError::OutOfMemory.into(),
    }
}

/// The source frames one batch of `SYS_MEMORY_WRITE` pinned, in the order of
/// their pages; each frame's count is lowered when the guard drops.
#[cfg(not(test))]
struct SourcePins
{
    /// The pinned frames, the first `pages` of them.
    frames: [u64; STORE_BATCH_PAGES],
    /// Frames pinned.
    pages: usize,
}

#[cfg(not(test))]
impl SourcePins
{
    /// No frame pinned.
    fn new() -> Self
    {
        Self {
            frames: [0; STORE_BATCH_PAGES],
            pages: 0,
        }
    }

    /// Raise the count of `phys` and keep it, as the next page's frame.
    ///
    /// # Errors
    /// `Err(())` when the frame's count is saturated, or the batch's frames
    /// are all held already, which a batch of at most [`STORE_BATCH_PAGES`]
    /// pages never reaches; nothing is pinned then.
    fn push(&mut self, phys: u64) -> Result<(), ()>
    {
        let slot = self.frames.get_mut(self.pages).ok_or(())?;
        crate::mm::frame_map::raise(phys)?;
        *slot = phys;
        // Bounded by the array's length: cannot saturate.
        self.pages = self.pages.saturating_add(1);
        Ok(())
    }

    /// The pinned frames, in page order.
    fn frames(&self) -> &[u64]
    {
        self.frames.get(..self.pages).unwrap_or(&[])
    }
}

#[cfg(not(test))]
impl Drop for SourcePins
{
    fn drop(&mut self)
    {
        for &phys in self.frames()
        {
            crate::mm::frame_map::lower(phys);
        }
    }
}

/// Store `pages` pages of `memory` from page `first`, one batch of a
/// direct-map store, under `sys_mem_map`'s protocol for its range: under the
/// object's read lock, bound the batch by the current size, pin its frames in
/// the frame map, check it lies at or above the page-rounded retype cursor,
/// resolve `handle` again to the object `held` names, and only then call
/// `store` once (core/kernel/docs/memory-internals.md § Frame Map Table).
///
/// `store(dst, len)` gets the direct-map address of the batch's first page
/// and the batch's bytes: a span valid for `len` bytes of writes, inside the
/// Memory object's region, which holds no kernel object and in which none can
/// be carved until `store` returns, and to which the kernel holds no
/// reference. User code may access these frames through a mapping at the same
/// time, as through any writable mapping of them: that is the holder's own
/// memory, which no kernel invariant reads. `store` runs with the read lock
/// and the pins held and interrupts masked; it MUST NOT block, and takes no
/// lock: a `pt_lock` holder may wait for a shootdown's acknowledgement from a
/// CPU spinning, interrupts masked, for this object's write lock, which waits
/// for this read lock.
///
/// # Errors
/// From the checks, with nothing stored: `InvalidArgument` (the batch lies
/// past the current size, or below the retype cursor), `InvalidCapability`
/// or `InsufficientRights` (the handle no longer names `held`'s object with
/// Map and Write), `OutOfMemory` (a frame's count is saturated). Otherwise
/// `store`'s.
///
/// # Safety
/// `cspace` is the caller's `CSpace`, non-null; `memory` is the Memory
/// object `held` pins. Syscall context with no lock held.
#[cfg(not(test))]
unsafe fn store_batch<E: From<SyscallError>>(
    cspace: *mut crate::cap::cspace::CSpace,
    handle: u64,
    held: &super::PinnedCap,
    memory: &crate::cap::object::MemoryObject,
    first: usize,
    pages: usize,
    store: impl FnOnce(*mut u8, usize) -> Result<(), BatchFailure<E>>,
) -> Result<(), BatchFailure<E>>
{
    use crate::cap::slot::MemRights;

    // The handle's second pin, declared before the read guard so that it
    // drops after it: a pin's release runs with no lock held
    // (`cap::object::release_ref`'s contract).
    let still_held;
    // Read-lock the object across the batch's checks and stores: a
    // concurrent `sys_memory_split` would otherwise shrink `memory.size` under
    // them.
    let _frame_guard = crate::cap::object::MemoryReadGuard::acquire(memory);
    let pins = pin_span(memory, first, pages)?;

    // Revocation/store boundary, as `sys_mem_map`'s: either this lookup sees
    // a revoke's cleared slot and the batch stores nothing, or the revoke's
    // issuer, reading the mapping count after it cleared the slot, sees the
    // pins and waits for them to drop, after the stores.
    // SAFETY: cspace is the caller's CSpace (contract); lookup_cap checks tag
    // and rights.
    still_held = unsafe { super::lookup_cap(cspace, handle, MemRights::MAP | MemRights::WRITE) }?;
    if still_held.object != held.object
    {
        return Err(SyscallError::InvalidCapability.into());
    }

    // The pinned span lies inside the Memory object's region, which the
    // kernel direct map covers, at or above the page-rounded retype cursor:
    // the span `store`'s contract gives it.
    let (virt, len) = pins.span();
    let stored = store(virt, len);

    drop(pins);
    stored
}

/// Pin the frames of pages `[first, first + pages)` of `memory`, one batch
/// of a direct-map call, under `sys_mem_map`'s protocol for its range: bound
/// the batch by the current size, pin its frames in the frame map, and check
/// that it lies at or above the page-rounded retype cursor
/// (core/kernel/docs/memory-internals.md § Frame Map Table). Returns the pins,
/// whose span is the batch's frames, the offset and the length clamped to
/// the object as data.
///
/// The caller holds `memory`'s read lock until it is done with the span, so
/// that no split shrinks the region under the check.
///
/// # Errors
/// `InvalidArgument` (the batch lies past the current size, or below the
/// retype cursor), `OutOfMemory` (a frame's count is saturated); nothing
/// stays pinned then.
#[cfg(not(test))]
fn pin_span(
    memory: &crate::cap::object::MemoryObject,
    first: usize,
    pages: usize,
) -> Result<FramePins, SyscallError>
{
    use crate::mm::PAGE_SIZE;

    let byte_offset = first
        .checked_mul(PAGE_SIZE)
        .ok_or(SyscallError::InvalidArgument)? as u64;
    let byte_len = pages
        .checked_mul(PAGE_SIZE)
        .ok_or(SyscallError::InvalidArgument)? as u64;
    let byte_end = byte_offset
        .checked_add(byte_len)
        .ok_or(SyscallError::InvalidArgument)?;
    // A split since the call's own check may have shrunk the region.
    if byte_end > memory.size
    {
        return Err(SyscallError::InvalidArgument);
    }
    // The physical span of the batch, the offset and the length clamped as
    // data (`nospec::mask_span_u64`), so the pins and the accesses of a path
    // past a mispredicted bound cover no frame outside the object.
    let (span_offset, span_len) =
        crate::arch::nospec::mask_span_u64(byte_offset, byte_len, memory.size);
    let phys_base = memory
        .base
        .checked_add(span_offset)
        .ok_or(SyscallError::InvalidArgument)?;
    let phys_end = phys_base
        .checked_add(span_len)
        .ok_or(SyscallError::InvalidArgument)?;

    // Retype/store boundary, as `sys_mem_map`'s retype/map boundary: with the
    // frames pinned before the cursor is read, either this batch sees a
    // concurrent retype's cursor or the retype sees the pins, so no object is
    // carved under the batch's accesses.
    let pins = FramePins::pin(phys_base, phys_end)?;
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    let retyped_end = crate::cap::retype::current_bump(memory)
        .div_ceil(PAGE_SIZE as u64)
        .saturating_mul(PAGE_SIZE as u64);
    if byte_offset < retyped_end
    {
        return Err(SyscallError::InvalidArgument);
    }

    Ok(pins)
}

/// `SYS_MEMORY_COPY` (84): copy pages of one Memory cap into pages of
/// another through the kernel's direct map.
///
/// Arguments, return, and errors: `core/kernel/docs/syscalls.md`
/// § `SYS_MEMORY_COPY` (84). The source is resolved with Map, the
/// destination with Map and Write, each whole range checked inside its
/// region's current size ([`resolve_pages`]), the source below the top of
/// RAM and the two spans disjoint ([`copy_spans_check`]), all before the
/// first batch; the batches ([`copy_batch`]) and the end of an entry are
/// [`store_run`]'s and `long_call::stops_after_batch`'s, as for
/// `SYS_MEMORY_ZERO` and `SYS_MEMORY_WRITE`, and a stopped entry is continued
/// with `dst_offset`, `page_count` and `src_offset` advanced past the pages
/// it copied.
#[cfg(not(test))]
pub fn sys_memory_copy(tf: UserFrame) -> Result<Progress, SyscallError>
{
    use crate::cap::slot::MemRights;

    let dst_idx = tf.arg(0);
    let dst_offset = tf.arg(1) as usize;
    let page_count = tf.arg(2) as usize;
    let src_idx = tf.arg(3);
    let src_offset = tf.arg(4) as usize;
    if page_count == 0
    {
        return Err(SyscallError::InvalidArgument);
    }
    let caller_cspace = caller_cspace()?;

    // A read of the source is what a read-only mapping could read: Map, as
    // SYS_MEM_MAP asks of one.
    // SAFETY: caller_cspace is the caller's CSpace, validated; syscall
    // context with no lock held.
    let src = unsafe {
        resolve_pages(
            caller_cspace,
            src_idx,
            MemRights::MAP,
            src_offset,
            page_count,
        )
    }?;
    // SAFETY: as for the source.
    let dst = unsafe {
        resolve_pages(
            caller_cspace,
            dst_idx,
            MemRights::MAP | MemRights::WRITE,
            dst_offset,
            page_count,
        )
    }?;
    // A region's base never changes, and each range lies inside its region
    // (resolve_pages), so neither span overflows.
    let src_span =
        phys_span(src.get().base, src_offset, page_count).ok_or(SyscallError::InvalidArgument)?;
    let dst_span =
        phys_span(dst.get().base, dst_offset, page_count).ok_or(SyscallError::InvalidArgument)?;
    copy_spans_check(src_span, dst_span, crate::mm::init::ram_top())?;

    let batch = |done: usize, pages: usize| {
        // `done` plus either offset passed the checks above, so the sums do
        // not saturate.
        // SAFETY: caller_cspace is the caller's CSpace; src and dst were
        // resolved in it, the source checked below the top of RAM and the
        // spans disjoint; no lock is held.
        unsafe {
            copy_batch(
                caller_cspace,
                &dst,
                dst_offset.saturating_add(done),
                &src,
                src_offset.saturating_add(done),
                pages,
            )
        }
        .map_err(BatchFailure::<SyscallError>::from)
    };
    let end = store_run(page_count, batch, super::long_call::stops_after_batch)?;
    Ok(match end
    {
        Pieces::Done => Progress::Done,
        Pieces::Stopped(done) => Progress::Continued(
            tf.continue_call(&copy_rest(dst_offset, page_count, src_offset, done)),
        ),
    })
}

/// Copy `pages` pages of `src` from page `src_first` to `dst` from page
/// `dst_first`, one batch of `SYS_MEMORY_COPY`: under both objects' read
/// locks, taken in [`read_lock_order`], check and pin each span as a store
/// batch checks its one ([`pin_span`]), the source's first, resolve each
/// handle again to the object its pin names, with the rights the call needs,
/// and only then copy. The batch copies all its pages or none.
///
/// # Errors
/// From the checks, with nothing copied: `InvalidArgument` (a span lies past
/// its object's current size, or below its retype cursor),
/// `InvalidCapability` or `InsufficientRights` (a handle no longer names its
/// object with Map, and Write for the destination), `OutOfMemory` (a
/// frame's count is saturated).
///
/// # Safety
/// `cspace` is the caller's `CSpace`, non-null; `src` and `dst` were
/// resolved in it ([`resolve_pages`]), and [`copy_spans_check`] passed for
/// their whole ranges, which hold these pages. Syscall context with no lock
/// held.
#[cfg(not(test))]
unsafe fn copy_batch(
    cspace: *mut crate::cap::cspace::CSpace,
    dst: &PinnedMemory,
    dst_first: usize,
    src: &PinnedMemory,
    src_first: usize,
    pages: usize,
) -> Result<(), SyscallError>
{
    use crate::cap::object::MemoryReadGuard;
    use crate::cap::slot::MemRights;

    // The handles' second pins, declared before the read guards so that they
    // drop after them: a pin's release runs with no lock held
    // (`cap::object::release_ref`'s contract).
    let src_still_held;
    let dst_still_held;
    // Both objects read-locked across the checks and the copy: a concurrent
    // `sys_memory_split` would otherwise shrink either size under them.
    let (first, second) = read_lock_order(
        (src.memory.as_ptr().addr(), src.get()),
        (dst.memory.as_ptr().addr(), dst.get()),
    );
    let _first_guard = MemoryReadGuard::acquire(first);
    let _second_guard = second.map(MemoryReadGuard::acquire);

    // Retype boundary, for each object as for a store batch's (pin_span).
    let src_pins = pin_span(src.get(), src_first, pages)?;
    let dst_pins = pin_span(dst.get(), dst_first, pages)?;

    // Revocation boundary, for each handle as for a store batch's
    // (store_batch): either the lookup sees a revoke's cleared slot and the
    // batch copies nothing, or the revoke's issuer sees the pins and waits
    // for them to drop, after the copy.
    // SAFETY: cspace is the caller's CSpace (contract); lookup_cap checks tag
    // and rights.
    src_still_held = unsafe { super::lookup_cap(cspace, src.handle, MemRights::MAP) }?;
    // SAFETY: as for the source.
    dst_still_held =
        unsafe { super::lookup_cap(cspace, dst.handle, MemRights::MAP | MemRights::WRITE) }?;
    if src_still_held.object != src.pin.object || dst_still_held.object != dst.pin.object
    {
        return Err(SyscallError::InvalidCapability);
    }

    let (from, src_len) = src_pins.span();
    let (to, dst_len) = dst_pins.span();
    // SAFETY: each span lies inside its Memory object's region, at or above
    // its page-rounded retype cursor, its frames pinned, under its read lock
    // (pin_span): it holds no kernel object and none can be carved in it
    // until the pins drop, so the kernel holds no reference into it. The
    // source lies below the top of RAM (copy_spans_check), which the direct
    // map covers but for the kernel stack guard pages: a Thread slab's lies
    // below its cursor while the thread lives, and the others are never
    // handed out (memory-internals.md § Kernel Stack Guards). The
    // destination is writable RAM, as a store batch's span is. The two spans
    // share no frame (copy_spans_check). User code may access either span
    // through a mapping meanwhile, as through any mapping of them, which
    // copy_once admits.
    unsafe {
        crate::arch::current::cpu::copy_once(to, from.cast_const(), src_len.min(dst_len));
    }

    drop(dst_pins);
    drop(src_pins);
    Ok(())
}

// Test stub.
#[cfg(test)]
pub fn sys_memory_zero(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

// Test stub.
#[cfg(test)]
pub fn sys_memory_write(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

// Test stub.
#[cfg(test)]
pub fn sys_memory_copy(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
mod tests
{
    use super::{
        BatchFailure, Pieces, STORE_BATCH_PAGES, copy_rest, copy_spans_check, merged_size,
        phys_span, prot_known, read_lock_order, requested_rights, split_prot, store_run,
        tail_split_at, write_rest, zero_rest,
    };
    use crate::cap::object::MemoryObject;
    use crate::cap::slot::{MemRights, Rights};

    /// A Memory object of `pages` pages at `base`, with `available` bytes in
    /// its ledger and its first `taken` bytes retyped.
    fn memory(base: u64, pages: u64, available: u64, taken: u64) -> MemoryObject
    {
        use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64};
        MemoryObject {
            header: crate::cap::object::KernelObjectHeader::new(
                crate::cap::object::ObjectType::Memory,
            ),
            base,
            size: pages * PAGE,
            available_bytes: AtomicU64::new(available),
            owns_memory: AtomicBool::new(true),
            allocator: crate::cap::retype::RetypeAllocator::bumped_to(taken),
            lock: AtomicU32::new(0),
            slot_count: AtomicU32::new(0),
        }
    }

    const PAGE: u64 = crate::mm::PAGE_SIZE as u64;

    // Defects caught: a split that leaves a half empty, one that carves its
    // tail over an object retyped from the parent, and a tail whose range or
    // ledger is not the rest of the parent's.
    #[test]
    fn a_split_takes_the_rest_of_the_object_above_what_was_retyped()
    {
        let object = memory(16 * PAGE, 4, 3 * PAGE, PAGE + 1);
        for refused in [0, PAGE, 4 * PAGE, 5 * PAGE]
        {
            assert_eq!(
                tail_split_at(&object, refused).err(),
                Some(syscall::SyscallError::InvalidArgument)
            );
        }
        let tail = tail_split_at(&object, 2 * PAGE).unwrap();
        assert_eq!(
            (tail.base, tail.size, tail.available),
            (18 * PAGE, 2 * PAGE, 2 * PAGE)
        );
        let last = memory(PAGE.wrapping_neg(), 2, 0, 0);
        assert!(tail_split_at(&last, PAGE).is_err(), "the base would wrap");
    }

    // Defects caught: a merge over a gap, of ranges of which one is not
    // owned, or of a tail something was retyped from, whose ledger or range
    // the parent would then hold wrongly.
    #[test]
    fn a_merge_takes_only_the_virgin_tail_a_split_of_the_parent_gives()
    {
        let parent = memory(16 * PAGE, 2, PAGE, PAGE);
        let merged = |tail: &MemoryObject| merged_size(&parent, tail).ok();
        assert_eq!(merged(&memory(18 * PAGE, 2, 2 * PAGE, 0)), Some(4 * PAGE));
        assert_eq!(merged(&memory(19 * PAGE, 2, 2 * PAGE, 0)), None);
        assert_eq!(merged(&memory(18 * PAGE, 2, PAGE, PAGE)), None);
        assert_eq!(merged(&memory(18 * PAGE, 2, 0, 0)), None, "not retypable");
        let unowned = memory(18 * PAGE, 2, 2 * PAGE, 0);
        unowned
            .owns_memory
            .store(false, core::sync::atomic::Ordering::Relaxed);
        assert_eq!(merged(&unowned), None);
    }

    // Defect caught: SYS_MEMORY_WRITE walked and pinned its source under the
    // caller's pt_lock inside the store, under the destination's read lock,
    // so a pt_lock holder waiting for a shootdown's acknowledgement from a CPU
    // spinning, interrupts masked, for that object's write lock (a split or a
    // merge), which waited for the read lock, closed a cycle. The walk runs
    // only in the kernel, so where it runs is read from the source: in the
    // batch's prepare step, which store_pages calls before store_batch takes
    // the read lock, and not in its store.
    #[test]
    fn memory_write_pins_its_source_before_the_destinations_lock()
    {
        let src = include_str!("mem.rs");
        let start = src
            .find("pub fn sys_memory_write(")
            .expect("sys_memory_write is defined");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("sys_memory_write ends")];
        let walk = body
            .find("pin_source_frames(")
            .expect("the source walk is in sys_memory_write");
        assert_eq!(body.matches("pin_source_frames(").count(), 1);
        let call = body.find("store_pages(").expect("store_pages is called");
        assert!(
            walk < call,
            "the walk is the prepare closure's, defined before the call"
        );

        let start = src.find("fn store_pages<").expect("store_pages is defined");
        let body = &src[start..];
        let body = &body[..body.find("\n}\n").expect("store_pages ends")];
        let prepare = body
            .find("prepare(done, pages)")
            .expect("store_pages prepares");
        let batch = body.find("store_batch(").expect("store_pages stores");
        assert!(
            prepare < batch,
            "the prepare step runs before the read lock"
        );
    }
    use syscall::SyscallError;

    // Defect caught: a prot bit the kernel does not know taken silently, so a
    // caller that asks for a restriction the call does not make sees success;
    // MAP_SHARED_TEXT taken by SYS_MEM_PROTECT, which marks nothing;
    // or the flag counted as a permission bit, so that the flag alone maps
    // read-only instead of deriving the permissions from the capability.
    #[test]
    fn a_prot_word_takes_its_permission_bits_and_the_flag_its_call_knows()
    {
        use syscall::{MAP_EXECUTABLE, MAP_READ, MAP_SHARED_TEXT, MAP_WRITABLE};
        // SYS_MEM_MAP: the permission bits and the flag, apart.
        assert_eq!(split_prot(0), Ok((0, false)));
        assert_eq!(split_prot(MAP_SHARED_TEXT), Ok((0, true)));
        assert_eq!(
            split_prot(MAP_SHARED_TEXT | MAP_EXECUTABLE | MAP_READ),
            Ok((MAP_EXECUTABLE | MAP_READ, true))
        );
        // SYS_MEM_PROTECT: the permission bits alone.
        assert_eq!(
            prot_known(MAP_WRITABLE | MAP_EXECUTABLE | MAP_READ, 0),
            Ok(())
        );
        assert_eq!(
            prot_known(MAP_SHARED_TEXT, 0),
            Err(SyscallError::InvalidArgument)
        );
        for stray in [1 << 3, 1 << 7, 1 << 9, 1 << 63]
        {
            assert_eq!(
                split_prot(stray | MAP_READ),
                Err(SyscallError::InvalidArgument),
                "{stray:#x}"
            );
            assert_eq!(
                prot_known(stray | MAP_READ, 0),
                Err(SyscallError::InvalidArgument),
                "{stray:#x}"
            );
        }
    }

    #[test]
    fn requested_rights_are_the_write_and_execute_of_prot_bits_alone()
    {
        let write = MemRights::WRITE.erase();
        let execute = MemRights::EXECUTE.erase();
        assert_eq!(requested_rights(0), Rights::NONE);
        assert_eq!(requested_rights(syscall::MAP_WRITABLE), write);
        assert_eq!(
            requested_rights(syscall::MAP_WRITABLE | syscall::MAP_EXECUTABLE),
            write | execute
        );
        // Bits outside the two name no right a map or protect checks.
        assert_eq!(requested_rights(!syscall::MAP_WRITABLE), execute);
    }

    /// A run that no batch fails and no stop ends stores the request
    /// exactly, in order, one batch at a time, each but the last whole, and
    /// consults the stop between two batches only.
    #[test]
    fn a_run_stores_the_request_in_order_one_batch_at_a_time()
    {
        assert_eq!(STORE_BATCH_PAGES, 16);
        for count in [1, 15, 16, 17, 31, 32, 33, 512, 1000]
        {
            let mut next = 0;
            let mut stops = 0;
            let got = store_run::<()>(
                count,
                |done, pages| {
                    assert_eq!(done, next, "count {count}");
                    assert!(pages > 0 && pages <= STORE_BATCH_PAGES, "count {count}");
                    if done + pages < count
                    {
                        assert_eq!(pages, STORE_BATCH_PAGES, "count {count}");
                    }
                    next = done + pages;
                    Ok(())
                },
                || {
                    stops += 1;
                    false
                },
            );
            assert_eq!(got, Ok(Pieces::Done));
            assert_eq!(next, count);
            assert_eq!(
                stops,
                count.div_ceil(STORE_BATCH_PAGES) - 1,
                "count {count}"
            );
        }
    }

    /// A stop after a batch ends the entry at the pages stored so far, where
    /// the call is continued, and a range of one batch never consults it, so
    /// every entry stores a batch.
    #[test]
    fn a_stop_ends_the_entry_at_the_pages_stored_and_never_precedes_a_batch()
    {
        let mut batches = 0;
        let got = store_run::<()>(
            100,
            |_, _| {
                batches += 1;
                Ok(())
            },
            || true,
        );
        assert_eq!(got, Ok(Pieces::Stopped(STORE_BATCH_PAGES)));
        assert_eq!(batches, 1);
        let one = store_run::<()>(
            STORE_BATCH_PAGES,
            |_, _| Ok(()),
            || panic!("the stop was consulted after the last batch"),
        );
        assert_eq!(one, Ok(Pieces::Done));
    }

    // The defect caught: an entry that stored pages and then returned a later
    // batch's error, or the pages stored as a count, instead of ending at the
    // first page it did not store, which leaves the caller no rest to continue
    // from; and a failed batch that stored its whole range continued with no
    // page left, which the next entry refuses as a zero count.
    #[test]
    fn a_failed_batch_is_the_error_only_when_the_entry_stored_nothing()
    {
        let fail = |stored| Err(BatchFailure { stored, error: 7 });
        assert_eq!(store_run(40, |_, _| fail(0), || false), Err(7));
        assert_eq!(
            store_run(40, |_, _| fail(5), || false),
            Ok(Pieces::Stopped(5))
        );
        let mut batches = 0;
        let got = store_run(
            40,
            |done, _| {
                batches += 1;
                if done == 0 { Ok(()) } else { fail(0) }
            },
            || false,
        );
        assert_eq!(got, Ok(Pieces::Stopped(STORE_BATCH_PAGES)));
        assert_eq!(batches, 2);
        let got = store_run(
            40,
            |done, _| if done < 32 { Ok(()) } else { fail(3) },
            || false,
        );
        assert_eq!(got, Ok(Pieces::Stopped(35)));
        let got = store_run(
            20,
            |done, pages| if done == 0 { Ok(()) } else { fail(pages + 10) },
            || false,
        );
        assert_eq!(got, Ok(Pieces::Done));
    }

    // The defect caught: a stopped store continued with an argument the
    // call does not advance (COPY's source handle, argument 3, instead of its
    // offset, argument 4), or with an argument left where the entry started,
    // so that the next entry stores the pages already stored again, or past
    // the range's end.
    #[test]
    fn a_stopped_store_continues_at_the_first_page_it_did_not_store()
    {
        let p = crate::mm::PAGE_SIZE as u64;
        assert_eq!(zero_rest(5, 100, 16), [(1, 21), (2, 84)]);
        assert_eq!(
            write_rest(5, 100, 0x40_0000, 16),
            [(1, 21), (2, 84), (3, 0x40_0000 + 16 * p)]
        );
        assert_eq!(copy_rest(5, 100, 7, 16), [(1, 21), (2, 84), (4, 23)]);
        // The last page of a range: one page left, after it.
        assert_eq!(zero_rest(0, 33, 32), [(1, 32), (2, 1)]);
    }

    /// A range's physical span is its region's base plus its offset, as long
    /// as its pages; a bound that overflows gives none, never a wrapped span.
    #[test]
    fn a_physical_span_is_exact_and_refuses_overflow()
    {
        let p = crate::mm::PAGE_SIZE as u64;
        assert_eq!(
            phys_span(0x8000_0000, 0, 1),
            Some((0x8000_0000, 0x8000_0000 + p))
        );
        assert_eq!(
            phys_span(0x1000, 3, 2),
            Some((0x1000 + 3 * p, 0x1000 + 5 * p))
        );
        assert_eq!(phys_span(u64::MAX - p + 1, 0, 1), None);
        assert_eq!(phys_span(0, usize::MAX, 1), None);
        assert_eq!(phys_span(0, 0, usize::MAX), None);
    }

    // The defects caught: a source above the top of RAM read through a
    // direct map that does not reach it (a kernel fault); and overlapping
    // ranges, whose result the call does not define.
    #[test]
    fn a_copy_refuses_a_source_past_ram_and_spans_sharing_a_frame()
    {
        let p = crate::mm::PAGE_SIZE as u64;
        let top = 0x1000_0000;
        // The source may end at the top of RAM, not past it, wherever the
        // destination lies; that check comes first.
        assert_eq!(copy_spans_check((top - p, top), (0, p), top), Ok(()));
        assert_eq!(
            copy_spans_check((top, top + p), (0, p), top),
            Err(SyscallError::InvalidAddress)
        );
        assert_eq!(
            copy_spans_check((top - p, top + p), (top - p, top), top),
            Err(SyscallError::InvalidAddress)
        );
        // Spans that touch share no frame; any shared frame refuses.
        assert_eq!(copy_spans_check((0, p), (p, 2 * p), top), Ok(()));
        assert_eq!(copy_spans_check((p, 2 * p), (0, p), top), Ok(()));
        for (src, dst) in [
            ((0, p), (0, p)),
            ((0, 2 * p), (p, 3 * p)),
            ((p, 3 * p), (0, 2 * p)),
            ((0, 4 * p), (p, 2 * p)),
            ((p, 2 * p), (0, 4 * p)),
        ]
        {
            assert_eq!(
                copy_spans_check(src, dst, top),
                Err(SyscallError::InvalidArgument),
                "src {src:?} dst {dst:?}"
            );
        }
    }

    // The defects caught: two read locks taken in descending address order,
    // which deadlocks against a merge holding the lower object's write lock
    // and waiting for the higher one's; and one object's read lock taken
    // twice, past the one reader a CPU holds.
    #[test]
    fn a_copy_takes_the_lower_lock_first_and_one_objects_lock_once()
    {
        assert_eq!(
            read_lock_order((0x100, 'a'), (0x200, 'b')),
            ('a', Some('b'))
        );
        assert_eq!(
            read_lock_order((0x200, 'a'), (0x100, 'b')),
            ('b', Some('a'))
        );
        assert_eq!(read_lock_order((0x100, 'a'), (0x100, 'b')), ('a', None));
    }
}
