// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/mm.rs

//! Tier 1 tests for memory management syscalls.
//!
//! Covers: `SYS_MEMORY_SPLIT`, `SYS_MEMORY_MERGE`, `SYS_MEM_MAP`, `SYS_MEM_UNMAP`,
//! `SYS_MEM_PROTECT`, `SYS_ASPACE_HARVEST`, and the 64 KiB NAPOT
//! groups those calls form, demote and re-form on riscv64.
//!
//! Memory cap layout after `aspace_cap`: the kernel mints one segment Memory
//! cap per init LOAD segment at Phase 9, in program-header order
//! (`core/kernel/docs/initialization.md` § Phase 9: Init Creation and Scheduler
//! Entry). For ktest's image:
//!   `aspace_cap + 1` — RODATA segment (R) Memory cap
//!   `aspace_cap + 2` — TEXT segment (RX) Memory cap
//!   `aspace_cap + 3` — RELRO segment (`.data.rel.ro`, `.dynamic`, `.got`) Memory cap
//!   `aspace_cap + 4` — DATA/BSS segment (RW) Memory cap
//!
//! Every segment cap carries full Memory rights (`MAP|WRITE|EXECUTE|RETYPE`);
//! the page-table protection of ktest's own segments is independent of cap
//! rights (see `core/kernel/docs/initialization.md` § Phase 9: Init Creation and
//! Scheduler Entry).
//!
//! Segment Memory caps own their physical memory (`owns_memory = true`; see
//! `core/kernel/docs/initialization.md` § Phase 9: Init Creation and Scheduler
//! Entry). Tests therefore MUST NOT `cap_delete` or otherwise dec-ref a
//! segment cap (or a tail derived from one) while the segment is still
//! mapped in ktest's own address space — the dealloc would buddy-free phys
//! pages still referenced by live PTEs and silently alias future allocations.
//! Split-boundary and delete exercises operate on pool-allocated frames.
//! `memory_split_merge` splits a segment cap and restores it through
//! `memory_merge` only (never `cap_delete`), and `init_segment_caps_aligned`
//! maps segment caps read-only through `mem_map`.

use syscall::{
    MAP_READ, MAP_WRITABLE, RIGHTS_ALL, RIGHTS_MEM_MAP_RW, cap_copy, cap_create_aspace,
    cap_create_cspace, cap_delete, cap_derive, cap_info, cap_info_memory_mappings, mem_map,
    mem_unmap,
};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_MEMORY_PHYS_BASE, CAP_INFO_MEMORY_SIZE, PAGE_SIZE,
    SyscallError, USER_VA_FLOOR,
};

use crate::page_view::{SpaceView, frame_tag, is_mapped, tag_frame};
use crate::{TestContext, TestResult};

/// Test virtual address: 5 GiB. Below ktest's PIE image, `InitInfo`, and stack
/// windows (`IMAGE_WINDOW`, `INIT_INFO_WINDOW`, `INIT_STACK_GUARD_WINDOW` in
/// `shared/process-layout`), so it overlaps no ktest mapping. Used consistently
/// across mm tests to avoid mapping conflicts.
const TEST_VA: u64 = 0x1_4000_0000;

// ── SYS_MEMORY_SPLIT / SYS_MEMORY_MERGE ─────────────────────────────────────────

/// Split-merge round-trip on the TEXT segment cap (`aspace_cap + 2`; the
/// local is named `rodata_cap`), using the in-place-shrink split semantics of
/// `sys_memory_split`.
///
/// Validates the full inverse relationship between `memory_split` and
/// `memory_merge`:
///
/// 1. Splitting the TEXT segment cap at one page shrinks the parent slot in place to a
///    single page and returns a new tail slot covering the remainder.
/// 2. Merging in the wrong order (tail, parent) is rejected — the
///    contiguity check requires `parent.base + parent.size == tail.base`.
/// 3. Merging in the correct order absorbs the tail back into the parent;
///    the parent slot survives.
/// 4. The merged cap can be re-split at the same offset, proving the
///    merge correctly restored the parent's size and base.
///
/// The test exclusively uses `memory_split` / `memory_merge` and never
/// `cap_delete` on a segment-derived tail. Segment caps own their
/// physical memory (kernel mint sets `owns_memory=true` for the
/// init-reap donation cascade), so a `cap_delete` of a tail whose phys
/// range is still mapped in ktest's own address space would buddy-free
/// pages while live PTEs alias them. `memory_merge` clears `owns_memory`
/// on the consumed tail before `dec_ref`, so the matching round-trip
/// leaves no dangling deletes and preserves the original mapping.
pub fn memory_split_merge(ctx: &TestContext) -> TestResult
{
    const PAGE: u64 = 0x1000;

    let rodata_cap = ctx
        .aspace_cap
        .checked_add(2)
        .ok_or("memory_split_merge: RODATA slot out of range")?;
    let tail =
        syscall::memory_split(rodata_cap, PAGE).map_err(|_| "memory_split on RODATA failed")?;
    if tail == rodata_cap
    {
        return Err("memory_split returned the parent's slot for the tail");
    }

    if syscall::memory_merge(tail, rodata_cap).is_ok()
    {
        return Err("memory_merge(tail, parent) should fail (contiguity reversed)");
    }

    syscall::memory_merge(rodata_cap, tail).map_err(|_| "memory_merge halves failed")?;

    let tail2 =
        syscall::memory_split(rodata_cap, PAGE).map_err(|_| "re-split of merged cap failed")?;
    if tail2 == rodata_cap
    {
        return Err("re-split returned parent slot for tail");
    }

    // Restore the TEXT segment cap to its original size via merge. Using `cap_delete`
    // here would dec-ref a Memory cap whose phys range is still mapped at
    // the TEXT segment's VA; the dealloc path would buddy-free pages live
    // in ktest's own page tables.
    syscall::memory_merge(rodata_cap, tail2).map_err(|_| "final memory_merge failed")?;
    Ok(())
}

/// Pages of the piece the shared-object cases split off `memory_base`.
const SHARED_PIECE_PAGES: u64 = 4;

/// Split [`SHARED_PIECE_PAGES`] pages off the top of `memory_base`; the piece is
/// a derivation root, as `memory_base` is.
fn split_shared_piece(ctx: &TestContext, case: &'static str) -> Result<u64, &'static str>
{
    let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE).map_err(|_| case)?;
    let keep = size
        .checked_sub(SHARED_PIECE_PAGES * PAGE_SIZE)
        .ok_or(case)?;
    syscall::memory_split(ctx.memory_base, keep).map_err(|_| case)
}

/// ktest's frame pool is one run of contiguous frames from a 64 KiB-aligned
/// physical address (`frame_pool::POOL_ALIGN`), so pool frame `i` is page
/// `i % 16` of its 64 KiB window in every boot, and the benchmarks that map
/// pool frames take the same riscv64 map, protect and harvest paths in every
/// environment.
pub fn frame_pool_placement(_ctx: &TestContext) -> TestResult
{
    let case = "frame_pool_placement: pool frames are not one aligned run";
    let first = crate::frame_pool::frame(0).ok_or("frame_pool_placement: the pool is empty")?;
    let base = cap_info(first, CAP_INFO_MEMORY_PHYS_BASE).map_err(|_| case)?;
    if base & (crate::frame_pool::POOL_ALIGN - 1) != 0
    {
        return Err(case);
    }
    let mut frames = 0usize;
    while let Some(cap) = crate::frame_pool::frame(frames)
    {
        let expected = (frames as u64).wrapping_mul(PAGE_SIZE).wrapping_add(base);
        if cap_info(cap, CAP_INFO_MEMORY_PHYS_BASE) != Ok(expected)
        {
            return Err(case);
        }
        frames = frames.saturating_add(1);
    }
    if frames != crate::frame_pool::POOL_SIZE
    {
        return Err("frame_pool_placement: the pool is not full");
    }
    Ok(())
}

/// The size of the Memory object `cap` names, or 0 when the query fails.
fn memory_size(cap: u64) -> u64
{
    cap_info(cap, CAP_INFO_MEMORY_SIZE).unwrap_or(0)
}

/// `SYS_MEMORY_SPLIT` refuses a Memory cap whose object another slot also
/// names, and leaves the object's size unchanged (core/kernel/docs/syscalls.md
/// § `SYS_MEMORY_SPLIT`).
///
/// Three holders of a shared object are refused: a derivation of the piece,
/// the piece itself while that derivation lives, and a derivation that a
/// delete of its parent left an unlinked root beside a sibling of the same
/// object. Once the last other slot goes, the split succeeds, and the halves
/// merge back into `memory_base`.
pub fn memory_split_shared_object_refused(ctx: &TestContext) -> TestResult
{
    const CASE: &str = "mm::memory_split_shared_object_refused: setup failed";
    let piece = split_shared_piece(ctx, CASE)?;
    let full = SHARED_PIECE_PAGES * PAGE_SIZE;

    let derived = cap_derive(piece, RIGHTS_ALL).map_err(|_| CASE)?;
    let by_child = syscall::memory_split(derived, PAGE_SIZE);
    let by_parent = syscall::memory_split(piece, PAGE_SIZE);
    let size_after = memory_size(piece);

    // A second derivation, then the piece's delete: both derivations become
    // roots that share the object with no derivation edge between them.
    let sibling = cap_derive(piece, RIGHTS_ALL).map_err(|_| CASE)?;
    cap_delete(piece).map_err(|_| CASE)?;
    let by_unlinked = syscall::memory_split(derived, PAGE_SIZE);
    let unlinked_size = memory_size(derived);
    cap_delete(sibling).map_err(|_| CASE)?;

    let tail = syscall::memory_split(derived, PAGE_SIZE)
        .map_err(|_| "mm::memory_split_shared_object_refused: split of the sole slot failed")?;
    syscall::memory_merge(derived, tail).map_err(|_| CASE)?;
    syscall::memory_merge(ctx.memory_base, derived).map_err(|_| CASE)?;

    if by_child.is_ok() || by_parent.is_ok() || by_unlinked.is_ok()
    {
        return Err("mm::memory_split_shared_object_refused: a shared Memory object was split");
    }
    if size_after != full || unlinked_size != full
    {
        return Err("mm::memory_split_shared_object_refused: a refused split changed the size");
    }
    Ok(())
}

/// 1 ms polls, about 2 s, that wait for a dead `CSpace`'s deferred teardown to
/// release its slots; stretched past [`crate::UNSCALED_CPUS`] CPUs through
/// [`crate::scaled_polls`].
const CSPACE_RELEASE_POLLS: u32 = 2000;

/// A `CSpace`'s teardown stops counting the slots it held: a piece copied into
/// a fresh `CSpace` is refused a split while the copy lives, and splits again
/// once the last capability to that `CSpace` is deleted and its teardown has
/// released the copy (core/kernel/docs/syscalls.md § `SYS_MEMORY_SPLIT`). The
/// teardown is deferred, so the split is retried, a 1 ms sleep apart, within
/// [`CSPACE_RELEASE_POLLS`].
pub fn memory_split_after_cspace_teardown(ctx: &TestContext) -> TestResult
{
    const CASE: &str = "mm::memory_split_after_cspace_teardown: setup failed";
    let piece = split_shared_piece(ctx, CASE)?;
    let cs = cap_create_cspace(ctx.memory_base, 4).map_err(|_| CASE)?;
    let shared_split =
        cap_copy(piece, cs, RIGHTS_ALL).map(|_| syscall::memory_split(piece, PAGE_SIZE));
    cap_delete(cs).map_err(|_| CASE)?;
    match shared_split
    {
        // No copy was made: the piece is still sole, so it merges back.
        Err(_) =>
        {
            syscall::memory_merge(ctx.memory_base, piece).ok();
            return Err(CASE);
        }
        // A split while the copy lived is the defect itself; the halves are
        // merged back as far as the kernel lets them.
        Ok(Ok(probe_tail)) =>
        {
            if syscall::memory_merge(piece, probe_tail).is_ok()
            {
                syscall::memory_merge(ctx.memory_base, piece).ok();
            }
            return Err(
                "mm::memory_split_after_cspace_teardown: a piece with a live copy was split",
            );
        }
        Ok(Err(_)) =>
        {}
    }

    let mut tail = None;
    for _ in 0..crate::scaled_polls(CSPACE_RELEASE_POLLS)
    {
        if let Ok(t) = syscall::memory_split(piece, PAGE_SIZE)
        {
            tail = Some(t);
            break;
        }
        let _ = syscall::thread_sleep(1);
    }
    // A slot the teardown left counted also refuses the merges below, so the
    // stuck split is reported before them, and the piece is left unmerged.
    let Some(tail) = tail
    else
    {
        return Err(
            "mm::memory_split_after_cspace_teardown: the split stayed refused after the copy's \
             CSpace was torn down",
        );
    };
    syscall::memory_merge(piece, tail).map_err(|_| CASE)?;
    syscall::memory_merge(ctx.memory_base, piece).map_err(|_| CASE)
}

/// `SYS_MEMORY_MERGE` refuses a parent or a tail whose object another slot also
/// names, and leaves both sizes unchanged (core/kernel/docs/syscalls.md
/// § `SYS_MEMORY_MERGE`).
///
/// The other slot is an unlinked root: each case derives two caps from one
/// half and deletes that half, so the derivations are roots, siblings of the
/// other half, that share one object. A merge through either half fails until
/// the extra root is deleted; the halves then merge and return to
/// `memory_base`.
pub fn memory_merge_shared_object_refused(ctx: &TestContext) -> TestResult
{
    const CASE: &str = "mm::memory_merge_shared_object_refused: setup failed";
    let piece = split_shared_piece(ctx, CASE)?;
    let tail = syscall::memory_split(piece, PAGE_SIZE).map_err(|_| CASE)?;

    // Parent shared: `head` and `head_extra` both name the parent's object.
    let head = cap_derive(piece, RIGHTS_ALL).map_err(|_| CASE)?;
    let head_extra = cap_derive(piece, RIGHTS_ALL).map_err(|_| CASE)?;
    cap_delete(piece).map_err(|_| CASE)?;
    let parent_shared = syscall::memory_merge(head, tail);
    let sizes_parent_case = (memory_size(head), memory_size(tail));
    cap_delete(head_extra).map_err(|_| CASE)?;

    // Tail shared: `rest` and `rest_extra` both name the tail's object.
    let rest = cap_derive(tail, RIGHTS_ALL).map_err(|_| CASE)?;
    let rest_extra = cap_derive(tail, RIGHTS_ALL).map_err(|_| CASE)?;
    cap_delete(tail).map_err(|_| CASE)?;
    let tail_shared = syscall::memory_merge(head, rest);
    let sizes_tail_case = (memory_size(head), memory_size(rest));
    cap_delete(rest_extra).map_err(|_| CASE)?;

    syscall::memory_merge(head, rest)
        .map_err(|_| "mm::memory_merge_shared_object_refused: merge of sole slots failed")?;
    syscall::memory_merge(ctx.memory_base, head).map_err(|_| CASE)?;

    if parent_shared.is_ok() || tail_shared.is_ok()
    {
        return Err("mm::memory_merge_shared_object_refused: a shared Memory object was merged");
    }
    let halves = (PAGE_SIZE, (SHARED_PIECE_PAGES - 1) * PAGE_SIZE);
    if sizes_parent_case != halves || sizes_tail_case != halves
    {
        return Err("mm::memory_merge_shared_object_refused: a refused merge changed a size");
    }
    Ok(())
}

/// 1 ms polls, about 2 s, that wait for a deleted `CSpace` to return its pages
/// to the ledger; stretched past [`crate::UNSCALED_CPUS`] CPUs through
/// [`crate::scaled_polls`].
const LEDGER_POLLS: u32 = 2000;

/// The `available_bytes` of the Memory object `cap` names.
fn memory_available(cap: u64, case: &'static str) -> Result<u64, &'static str>
{
    cap_info(cap, CAP_INFO_MEMORY_AVAILABLE).map_err(|_| case)
}

/// A split through a capability without Retype keeps the ledger of the object
/// it names, so `mem_map` never reaches a kernel object still live in it
/// (core/kernel/docs/syscalls.md § `SYS_MEMORY_SPLIT`).
///
/// Two one-page `CSpace`s are retyped from a three-page piece, whose
/// capability is then deleted, which leaves the object to a derivation with Map
/// and Write alone. The derivation is split above the two, and the lower
/// `CSpace` is deleted. The upper one still lies on page 1, so a map of that
/// page is refused. A ledger that kept the tail's page would take the free for
/// the last one, set the retype cursor back, and let the map reach the live
/// `CSpace`. Once the second `CSpace` is deleted too, the halves merge back
/// with their whole ledger.
///
/// The three pages stay with the derivation, whose object no capability can
/// retype again: it does not merge with `memory_base`, whose rights differ, and
/// it is not deleted, since its object owns its frames and no allocator takes
/// them back after boot.
pub fn memory_split_without_retype_keeps_ledger(ctx: &TestContext) -> TestResult
{
    const CASE: &str = "mm::memory_split_without_retype_keeps_ledger: setup failed";
    const PAGES: u64 = 3;
    let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE).map_err(|_| CASE)?;
    let keep = size.checked_sub(PAGES * PAGE_SIZE).ok_or(CASE)?;
    let piece = syscall::memory_split(ctx.memory_base, keep).map_err(|_| CASE)?;
    let low = cap_create_cspace(piece, 1).map_err(|_| CASE)?;
    let high = cap_create_cspace(piece, 1).map_err(|_| CASE)?;
    let narrow = cap_derive(piece, RIGHTS_MEM_MAP_RW).map_err(|_| CASE)?;
    cap_delete(piece).map_err(|_| CASE)?;

    let tail = syscall::memory_split(narrow, 2 * PAGE_SIZE)
        .map_err(|_| "mm::memory_split_without_retype_keeps_ledger: the split was refused")?;
    let after_split = memory_available(narrow, CASE)?;
    let tail_after_split = memory_available(tail, CASE)?;
    cap_delete(low).map_err(|_| CASE)?;
    let page = after_split.saturating_add(PAGE_SIZE);
    crate::spawn::wait_memory_baseline(narrow, page, crate::scaled_polls(LEDGER_POLLS))?;
    // Page 1 holds the live `high`.
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), off every
    // Rust object and IPC page of ktest; a kernel that took the map would leave
    // a read-only view of the page there, which nothing reads.
    let mapped = unsafe { mem_map(narrow, ctx.aspace_cap, TEST_VA, 1, 1, MAP_READ) };
    if mapped.is_ok()
    {
        // SAFETY: TEST_VA is the scratch page just mapped, which no reference
        // reaches.
        unsafe { mem_unmap(ctx.aspace_cap, TEST_VA, 1) }.map_err(|_| CASE)?;
        return Err(
            "mm::memory_split_without_retype_keeps_ledger: a live kernel object was mapped",
        );
    }
    if mapped != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("mm::memory_split_without_retype_keeps_ledger: wrong refusal of the map");
    }
    if (after_split, tail_after_split) != (0, PAGE_SIZE)
    {
        return Err(
            "mm::memory_split_without_retype_keeps_ledger: the split kept the tail's bytes",
        );
    }

    cap_delete(high).map_err(|_| CASE)?;
    crate::spawn::wait_memory_baseline(narrow, 2 * PAGE_SIZE, crate::scaled_polls(LEDGER_POLLS))?;
    syscall::memory_merge(narrow, tail)
        .map_err(|_| "mm::memory_split_without_retype_keeps_ledger: the halves did not merge")?;
    if memory_available(narrow, CASE)? != PAGES * PAGE_SIZE
    {
        return Err("mm::memory_split_without_retype_keeps_ledger: the merge lost the ledger");
    }
    Ok(())
}

// ── SYS_MEM_MAP / SYS_MEM_UNMAP ──────────────────────────────────────────────

/// `mem_map` maps a frame page into the address space; `mem_unmap` removes it.
///
/// Allocates a frame from the pool, maps it, reads the page as mapped,
/// then unmaps and returns the frame to the pool.
pub fn mem_map_unmap(ctx: &TestContext) -> TestResult
{
    let mut memory_cap = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("mem_map_unmap: frame pool exhausted")?;

    // Map one page at TEST_VA, offset 0 within the cap region.
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), off every
    // Rust object and IPC page of ktest.
    unsafe { memory_cap.map(TEST_VA) }.map_err(|_| "mem_map failed")?;

    // Verify the mapping appears in the address space.
    if !is_mapped(ctx.thread_cap, TEST_VA)?
    {
        return Err("mem_map returned success but the page is not mapped");
    }

    // FrameGuard drop unmaps and returns frame to pool.
    Ok(())
}

// ── SYS_MEM_PROTECT ───────────────────────────────────────────────────────────

/// `mem_protect` changes permission flags on an existing mapping.
///
/// Maps a frame page and sets it read-only (prot = 0: no WRITE, no EXECUTE);
/// `FrameGuard`'s drop unmaps it. The test checks only that `mem_protect`
/// succeeds; it does not write to the page to observe the resulting fault.
pub fn mem_protect(ctx: &TestContext) -> TestResult
{
    let mut memory_cap = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("mem_protect: frame pool exhausted")?;

    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), off every
    // Rust object and IPC page of ktest.
    unsafe { memory_cap.map(TEST_VA) }.map_err(|_| "mem_map for protect test failed")?;

    // prot = 0: read-only. Always valid regardless of Memory cap rights.
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { syscall::mem_protect(memory_cap.cap(), ctx.aspace_cap, TEST_VA, 1, 0) }
        .map_err(|_| "mem_protect (read-only) failed")?;

    // FrameGuard drop unmaps and returns frame to pool.
    Ok(())
}

// ── SYS_MEM_PROTECT negative ──────────────────────────────────────────────────

/// `mem_protect` on an unmapped virtual address must return an error.
pub fn mem_protect_unmapped_err(ctx: &TestContext) -> TestResult
{
    let memory_cap =
        crate::frame_pool::alloc().ok_or("mem_protect_unmapped_err: frame pool exhausted")?;
    // 0x1000_0000 is not mapped by ktest.
    let unmapped_va = 0x1000_0000u64;
    // SAFETY: nothing is mapped at `unmapped_va` (the test's premise), so the
    // kernel refuses the reprotect and changes nothing.
    let err = unsafe { syscall::mem_protect(memory_cap, ctx.aspace_cap, unmapped_va, 1, 0) };

    // SAFETY: memory_cap was allocated from pool and never mapped.
    unsafe { crate::frame_pool::free(memory_cap) };

    if err.is_ok()
    {
        return Err("mem_protect on unmapped VA should fail");
    }
    Ok(())
}

// ── SYS_MEM_UNMAP idempotent ──────────────────────────────────────────────────

/// Unmapping an already-unmapped VA is a no-op, not an error.
pub fn mem_unmap_idempotent(ctx: &TestContext) -> TestResult
{
    let mut memory_cap = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("mem_unmap_idempotent: frame pool exhausted")?;

    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), off every
    // Rust object and IPC page of ktest.
    unsafe { memory_cap.map(TEST_VA) }.map_err(|_| "mem_map for idempotent-unmap test failed")?;
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_unmap(ctx.aspace_cap, TEST_VA, 1) }.map_err(|_| "first mem_unmap failed")?;
    // Second unmap of the same range must succeed (no-op).
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_unmap(ctx.aspace_cap, TEST_VA, 1) }
        .map_err(|_| "second mem_unmap (idempotent) failed")?;

    // FrameGuard drop will try to unmap again (third time) — also idempotent.
    Ok(())
}

// ── SYS_MEM_MAP negative ──────────────────────────────────────────────────────

/// `mem_map` with a non-page-aligned virtual address must return an error.
pub fn mem_map_unaligned_vaddr_err(ctx: &TestContext) -> TestResult
{
    let memory_cap =
        crate::frame_pool::alloc().ok_or("mem_map_unaligned_vaddr_err: frame pool exhausted")?;
    // SAFETY: `TEST_VA + 1` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let err = unsafe { mem_map(memory_cap, ctx.aspace_cap, TEST_VA + 1, 0, 1, MAP_WRITABLE) };

    // SAFETY: memory_cap was allocated from pool and never successfully mapped.
    unsafe { crate::frame_pool::free(memory_cap) };

    if err.is_ok()
    {
        return Err("mem_map with unaligned vaddr should fail");
    }
    Ok(())
}

/// `mem_map` targeting the kernel virtual address half must return an error.
///
/// The kernel image's top-2-GiB base is in the kernel half and canonical in
/// every paging mode on both architectures.
pub fn mem_map_kernel_half_err(ctx: &TestContext) -> TestResult
{
    let memory_cap =
        crate::frame_pool::alloc().ok_or("mem_map_kernel_half_err: frame pool exhausted")?;
    let kernel_va: u64 = 0xFFFF_FFFF_8000_0000;
    // SAFETY: `kernel_va` lies in the kernel half, which the kernel refuses
    // (the test's premise), so the call maps nothing.
    let err = unsafe { mem_map(memory_cap, ctx.aspace_cap, kernel_va, 0, 1, MAP_WRITABLE) };

    // SAFETY: memory_cap was allocated from pool and never successfully mapped.
    unsafe { crate::frame_pool::free(memory_cap) };

    if err.is_ok()
    {
        return Err("mem_map into kernel address space should fail");
    }
    Ok(())
}

/// No mapping covers a page below `USER_VA_FLOOR`: `mem_map` at VA 0, at the
/// page below the floor, and over a span from that page across the floor, and
/// `mem_unmap` and `mem_protect` at VA 0, each fail with `InvalidAddress`.
///
/// The span is two pages of a one-page frame, which the kernel would refuse
/// with `InvalidArgument` past the range check; `InvalidAddress` shows the
/// floor refused it.
pub fn mem_map_below_floor_err(ctx: &TestContext) -> TestResult
{
    const REFUSED: Result<(), i64> = Err(SyscallError::InvalidAddress as i64);
    let below = USER_VA_FLOOR - PAGE_SIZE;
    let memory_cap =
        crate::frame_pool::alloc().ok_or("mem_map_below_floor_err: frame pool exhausted")?;

    // SAFETY: each span starts below `USER_VA_FLOOR`, which the kernel refuses
    // (the test's premise), so no call maps, unmaps, or reprotects a page.
    let at_zero = unsafe { mem_map(memory_cap, ctx.aspace_cap, 0, 0, 1, MAP_WRITABLE) };
    // SAFETY: as above.
    let below_floor = unsafe { mem_map(memory_cap, ctx.aspace_cap, below, 0, 1, MAP_WRITABLE) };
    // SAFETY: as above.
    let across_floor = unsafe { mem_map(memory_cap, ctx.aspace_cap, below, 0, 2, MAP_WRITABLE) };
    // SAFETY: as above.
    let unmap_zero = unsafe { mem_unmap(ctx.aspace_cap, 0, 1) };
    // SAFETY: as above.
    let protect_zero = unsafe { syscall::mem_protect(memory_cap, ctx.aspace_cap, 0, 1, 0) };

    // SAFETY: memory_cap was allocated from pool and never successfully mapped.
    unsafe { crate::frame_pool::free(memory_cap) };

    if at_zero != REFUSED
    {
        return Err("mem_map at VA 0 should fail with InvalidAddress");
    }
    if below_floor != REFUSED
    {
        return Err("mem_map of the page below USER_VA_FLOOR should fail with InvalidAddress");
    }
    if across_floor != REFUSED
    {
        return Err("mem_map across USER_VA_FLOOR should fail with InvalidAddress");
    }
    if unmap_zero != REFUSED
    {
        return Err("mem_unmap at VA 0 should fail with InvalidAddress");
    }
    if protect_zero != REFUSED
    {
        return Err("mem_protect at VA 0 should fail with InvalidAddress");
    }
    Ok(())
}

// ── SYS_MEMORY_SPLIT negative ──────────────────────────────────────────────────

/// `memory_split` at offset 0 must return an error (left half would be empty).
pub fn memory_split_at_zero_err(_ctx: &TestContext) -> TestResult
{
    let memory_cap =
        crate::frame_pool::alloc().ok_or("memory_split_at_zero_err: frame pool exhausted")?;
    let err = syscall::memory_split(memory_cap, 0);

    // If split fails (expected), the Memory cap is still valid, so return it to pool.
    // SAFETY: memory_cap was allocated from pool; split failed so it's still intact.
    unsafe { crate::frame_pool::free(memory_cap) };

    if err.is_ok()
    {
        return Err("memory_split at offset 0 should fail (zero-size left half)");
    }
    Ok(())
}

// ── SYS_MEM_PROTECT negative ──────────────────────────────────────────────────

/// `mem_protect` requesting permissions beyond the Memory cap's rights must fail.
///
/// Maps a full-rights pool frame, then derives a no-WRITE cap over the same
/// frame and requests WRITE through it via `mem_protect` — which must be rejected
/// with `InsufficientRights`. Attenuation supplies the no-WRITE cap: every RAM
/// frame the kernel mints (init segments included) carries full rights, so a
/// segment cap can no longer serve as the no-WRITE surface.
pub fn mem_protect_exceeds_cap_rights_err(ctx: &TestContext) -> TestResult
{
    // Use a VA distinct from TEST_VA to avoid conflicts.
    const PROTECT_TEST_VA: u64 = 0x1_4100_0000;

    let mut frame = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("mem_protect_exceeds_cap_rights_err: frame pool exhausted")?;
    // SAFETY: `PROTECT_TEST_VA` is a scratch VA (crate docs § Scratch VAs), off every
    // Rust object and IPC page of ktest.
    unsafe { frame.map(PROTECT_TEST_VA) }.map_err(|_| "mem_map for protect-rights test failed")?;

    // Attenuate to a no-WRITE cap (MAP only) over the same frame; mem_protect
    // checks the requested perms against this cap's rights, not the mapping cap.
    let ro_cap = syscall::cap_derive(frame.cap(), syscall::RIGHTS_MEM_MAP)
        .map_err(|_| "mem_protect_exceeds_cap_rights_err: cap_derive failed")?;

    // Read-only cap has no WRITE — requesting WRITE must fail.
    // SAFETY: `PROTECT_TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let err =
        unsafe { syscall::mem_protect(ro_cap, ctx.aspace_cap, PROTECT_TEST_VA, 1, MAP_WRITABLE) };

    // The parent frame keeps the object alive, so deleting the derived slot is
    // safe; FrameGuard's drop unmaps PROTECT_TEST_VA and returns the frame.
    syscall::cap_delete(ro_cap).ok();
    drop(frame);

    if err.is_ok()
    {
        return Err("mem_protect with WRITE on a read-only cap should fail (InsufficientRights)");
    }
    Ok(())
}

// ── SYS_MEM_MAP (multi-page) ─────────────────────────────────────────────────

/// `mem_map` with `page_count`=2 maps two consecutive pages.
///
/// Allocates two frames, tags them, maps them at consecutive VAs, and checks
/// that each page shows its own frame.
pub fn mem_map_multi_page(ctx: &TestContext) -> TestResult
{
    const MULTI_VA: u64 = 0x1_4200_0000;

    // The guards unmap and return both frames on every exit path.
    let mut frame_a = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("mem_map_multi_page: memory_a exhausted")?;
    let mut frame_b = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("mem_map_multi_page: memory_b exhausted")?;

    for (frame, tag) in [(&frame_a, 0xA), (&frame_b, 0xB)]
    {
        // SAFETY: the frame came from the pool, so it holds no Rust object.
        unsafe { tag_frame(frame.cap(), 0, tag) }
            .map_err(|_| "mem_map_multi_page: memory_write failed")?;
    }

    // Map each cap at consecutive pages.
    // SAFETY: `MULTI_VA` is a scratch VA (crate docs § Scratch VAs), off every
    // Rust object and IPC page of ktest.
    unsafe { frame_a.map(MULTI_VA) }.map_err(|_| "mem_map memory_a failed")?;
    // SAFETY: `MULTI_VA` is a scratch VA (crate docs § Scratch VAs), off every
    // Rust object and IPC page of ktest.
    unsafe { frame_b.map(MULTI_VA + 0x1000) }.map_err(|_| "mem_map memory_b failed")?;

    if frame_tag(ctx.thread_cap, MULTI_VA) != Ok(0xA)
        || frame_tag(ctx.thread_cap, MULTI_VA + 0x1000) != Ok(0xB)
    {
        return Err("mem_map_multi_page: a page does not show its own frame");
    }
    Ok(())
}

// ── SYS_MEM_MAP (zero pages) ─────────────────────────────────────────────────

/// `mem_map` with `page_count`=0 must return `InvalidArgument`.
pub fn mem_map_zero_pages_err(ctx: &TestContext) -> TestResult
{
    let memory_cap =
        crate::frame_pool::alloc().ok_or("mem_map_zero_pages_err: frame pool exhausted")?;
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let err = unsafe { mem_map(memory_cap, ctx.aspace_cap, TEST_VA, 0, 0, MAP_WRITABLE) };

    // SAFETY: memory_cap allocated from pool and never mapped.
    unsafe { crate::frame_pool::free(memory_cap) };

    if err.is_ok()
    {
        return Err("mem_map with page_count=0 should fail");
    }
    Ok(())
}

// ── SYS_MEM_MAP (offset beyond Memory cap) ───────────────────────────────────

/// `mem_map` with `offset_pages` that exceeds the Memory cap size must fail.
pub fn mem_map_offset_beyond_memory_err(ctx: &TestContext) -> TestResult
{
    let memory_cap = crate::frame_pool::alloc()
        .ok_or("mem_map_offset_beyond_memory_err: frame pool exhausted")?;
    // Pool frames are single-page (4 KiB). offset_pages=1 means byte offset 0x1000,
    // which is at the end of the cap region — mapping 1 page from there overflows.
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let err = unsafe { mem_map(memory_cap, ctx.aspace_cap, TEST_VA, 1, 1, MAP_WRITABLE) };

    // SAFETY: memory_cap allocated from pool and never mapped.
    unsafe { crate::frame_pool::free(memory_cap) };

    if err.is_ok()
    {
        return Err("mem_map with offset beyond Memory cap size should fail");
    }
    Ok(())
}

// ── SYS_MEM_UNMAP (unaligned VA) ─────────────────────────────────────────────

/// `mem_unmap` with a non-page-aligned virtual address must return an error.
pub fn mem_unmap_unaligned_err(ctx: &TestContext) -> TestResult
{
    // SAFETY: `TEST_VA + 1` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let err = unsafe { mem_unmap(ctx.aspace_cap, TEST_VA + 1, 1) };
    if err.is_ok()
    {
        return Err("mem_unmap with unaligned VA should fail");
    }
    Ok(())
}

// ── SYS_MEM_PROTECT (W^X) ───────────────────────────────────────────────────

/// `mem_protect` with both WRITE (bit 1) and EXECUTE (bit 2) set must fail.
pub fn mem_protect_wx_err(ctx: &TestContext) -> TestResult
{
    const WX_TEST_VA: u64 = 0x1_4300_0000;

    let mut memory_cap = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("mem_protect_wx_err: frame pool exhausted")?;
    // SAFETY: `WX_TEST_VA` is a scratch VA (crate docs § Scratch VAs), off every
    // Rust object and IPC page of ktest.
    unsafe { memory_cap.map(WX_TEST_VA) }.map_err(|_| "mem_map for wx test failed")?;

    // SAFETY: `WX_TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let err = unsafe {
        syscall::mem_protect(
            memory_cap.cap(),
            ctx.aspace_cap,
            WX_TEST_VA,
            1,
            MAP_WRITABLE | syscall::MAP_EXECUTABLE,
        )
    };
    if err.is_ok()
    {
        return Err("mem_protect with WRITE|EXECUTE should fail (W^X violation)");
    }
    Ok(())
}

// ── SYS_MEM_MAP (W^X via prot_bits) ─────────────────────────────────────────

/// `mem_map` with `prot_bits` specifying both WRITE and EXECUTE must fail.
pub fn mem_map_wx_prot_err(ctx: &TestContext) -> TestResult
{
    let memory_cap = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("mem_map_wx_prot_err: frame pool exhausted")?;

    // SAFETY: `0x1_4400_0000` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let err = unsafe {
        mem_map(
            memory_cap.cap(),
            ctx.aspace_cap,
            0x1_4400_0000,
            0,
            1,
            MAP_WRITABLE | syscall::MAP_EXECUTABLE,
        )
    };

    if err.is_ok()
    {
        return Err("mem_map with WRITE|EXECUTE prot_bits should fail (W^X violation)");
    }
    // FrameGuard drop returns the cap to pool (no unmap needed since map failed).
    drop(memory_cap);
    Ok(())
}

// ── SYS_MEM_MAP and SYS_MEM_PROTECT (bits outside the prot word) ───────────────

/// A prot word with a bit its call does not take is refused with
/// `InvalidArgument`, so no restriction a caller asks for is dropped silently:
/// `mem_map` with a bit outside the permission bits and `MAP_SHARED_TEXT`,
/// which maps nothing, and `mem_protect` with `MAP_SHARED_TEXT`, which marks
/// nothing.
pub fn mem_prot_unknown_bit_err(ctx: &TestContext) -> TestResult
{
    const VA: u64 = 0x1_4400_0000;
    let invalid = Err(syscall_abi::SyscallError::InvalidArgument as i64);
    let mut memory_cap = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("mem_prot_unknown_bit_err: frame pool exhausted")?;

    // SAFETY: `VA` is a scratch VA (crate docs § Scratch VAs), so the span holds
    // no Rust object or IPC page of ktest; a refused call maps nothing.
    let unknown = unsafe {
        mem_map(
            memory_cap.cap(),
            ctx.aspace_cap,
            VA,
            0,
            1,
            MAP_WRITABLE | (1 << 9),
        )
    };
    if unknown != invalid
    {
        return Err("mem_prot_unknown_bit_err: mem_map took a prot bit it does not know");
    }
    if is_mapped(ctx.thread_cap, VA)?
    {
        return Err("mem_prot_unknown_bit_err: a refused mem_map mapped the page");
    }

    // SAFETY: as above; the guard's drop unmaps the page.
    unsafe { memory_cap.map(VA) }.map_err(|_| "mem_prot_unknown_bit_err: mem_map failed")?;
    // SAFETY: as above.
    let shared = unsafe {
        syscall::mem_protect(
            memory_cap.cap(),
            ctx.aspace_cap,
            VA,
            1,
            MAP_READ | syscall::MAP_SHARED_TEXT,
        )
    };
    if shared != invalid
    {
        return Err("mem_prot_unknown_bit_err: mem_protect took MAP_SHARED_TEXT");
    }
    Ok(())
}

// ── SYS_MEMORY_SPLIT (offset at end) ─────────────────────────────────────────

/// `memory_split` with offset >= `memory_size` must return an error (right half empty).
pub fn memory_split_at_end_err(_ctx: &TestContext) -> TestResult
{
    let memory_cap =
        crate::frame_pool::alloc().ok_or("memory_split_at_end_err: frame pool exhausted")?;
    // Pool frames are 4 KiB (1 page). Splitting at offset 0x1000 = entire cap
    // leaves right half empty.
    let err = syscall::memory_split(memory_cap, 0x1000);

    // SAFETY: memory_cap allocated from pool; split failed so it's still intact.
    unsafe { crate::frame_pool::free(memory_cap) };

    if err.is_ok()
    {
        return Err("memory_split at offset >= memory_size should fail");
    }
    Ok(())
}

// ── Init segment Memory cap alignment (issue #56) ────────────────────────────

/// Every init segment Memory cap exposes a page-aligned `base` and whole-page
/// `size` to userspace, even when the underlying ELF segment has a sub-page
/// `p_vaddr` (i.e. the ktest binary contains a non-empty `.data` section).
///
/// Maps the first page of each of the first three segment caps (RODATA,
/// TEXT, RELRO) read-only at `SEG_PROBE_VA` and checks that the cap's base is
/// page-aligned and the page is mapped. The kernel `debug_assert!`s page
/// alignment inside `PageTableEntry::new_page`, so a misaligned cap would panic
/// at the map.
///
/// Regression for issue #56: with the Phase 9 cap-mint masking off, the
/// non-zero `fpu::SUB_PAGE_SENTINEL` static would push the RW segment's VA
/// off a page boundary and trigger `PageTableEntry::new_page`'s
/// `page PA not 4 KiB-aligned` panic during the first mapping below.
pub fn init_segment_caps_aligned(ctx: &TestContext) -> TestResult
{
    // Its own VA, distinct from `mem_protect_wx_err`'s `WX_TEST_VA`, so a
    // probe page this test leaves mapped cannot collide with that test's map.
    const SEG_PROBE_VA: u64 = 0x1_4400_0000;
    // Phase 9 mints one Memory cap per init LOAD segment, in contiguous slots
    // from `aspace_cap + 1`. ktest's image has four (RODATA, TEXT, RELRO,
    // DATA/BSS); this loop probes only the first three, so the DATA/BSS cap
    // at `aspace_cap + 4` is not probed.
    const SEG_COUNT: u64 = 3;

    for i in 0..SEG_COUNT
    {
        let seg_cap = ctx
            .aspace_cap
            .checked_add(1)
            .and_then(|first| first.checked_add(i))
            .ok_or("segment cap slot out of range")?;
        // Map read-only via explicit prot (not prot=0): segment caps are now
        // full-rights, so deriving perms from cap rights would request W+X and
        // trip W^X. Explicit MAP_READ maps read-only regardless of cap rights;
        // the probe only needs the page mapped.
        // SAFETY: `SEG_PROBE_VA` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        unsafe { mem_map(seg_cap, ctx.aspace_cap, SEG_PROBE_VA, 0, 1, MAP_READ) }
            .map_err(|_| "init_segment_caps_aligned: mem_map failed")?;

        // Unmap before judging the query, so no exit path leaves ktest's own
        // segment page mapped at the probe VA.
        let mapped = is_mapped(ctx.thread_cap, SEG_PROBE_VA);
        // SAFETY: `SEG_PROBE_VA` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        let unmapped = unsafe { mem_unmap(ctx.aspace_cap, SEG_PROBE_VA, 1) };
        let base = cap_info(seg_cap, CAP_INFO_MEMORY_PHYS_BASE)
            .map_err(|_| "init_segment_caps_aligned: cap_info(PHYS_BASE) failed")?;
        if !base.is_multiple_of(PAGE_SIZE)
        {
            return Err("init_segment_caps_aligned: segment cap base is not page-aligned");
        }
        if !mapped?
        {
            return Err("init_segment_caps_aligned: segment cap mapped nothing");
        }
        unmapped.map_err(|_| "init_segment_caps_aligned: mem_unmap failed")?;
    }

    // Touch the sentinel static so the optimiser keeps `.data` populated.
    let _ = crate::unit::fpu::SUB_PAGE_SENTINEL.load(core::sync::atomic::Ordering::Relaxed);
    Ok(())
}

// ── SYS_ASPACE_HARVEST ───────────────────────────────────────────────────────

/// Scratch VA (crate docs § Scratch VAs) of the harvest tests' pages, distinct
/// from every other test's VA.
const HARVEST_VA: u64 = 0x1_9000_0000;

/// Pages the harvest tests map from [`HARVEST_VA`]; the page after them stays
/// unmapped.
const HARVEST_PAGES: usize = 8;

/// The pool frames mapped at the [`HARVEST_PAGES`] pages from [`HARVEST_VA`],
/// unmapped and returned by their guards' drop.
struct HarvestPages
{
    _frames: [Option<crate::frame_pool::FrameGuard>; HARVEST_PAGES],
}

impl HarvestPages
{
    /// Map one pool frame at each page. No code reads or writes a page here,
    /// so no translation of one is cached before the first harvest.
    fn map(ctx: &TestContext, case: &'static str) -> Result<Self, &'static str>
    {
        let mut frames: [Option<crate::frame_pool::FrameGuard>; HARVEST_PAGES] = Default::default();
        for (i, slot) in frames.iter_mut().enumerate()
        {
            let mut frame = crate::frame_pool::FrameGuard::new(ctx.aspace_cap).ok_or(case)?;
            // SAFETY: the page is a scratch VA (crate docs § Scratch VAs), off
            // every Rust object and IPC page of ktest.
            unsafe { frame.map(harvest_page(i)) }.map_err(|_| case)?;
            *slot = Some(frame);
        }
        Ok(HarvestPages { _frames: frames })
    }
}

/// The address of harvest page `i`; `i` is at most [`HARVEST_PAGES`], so the
/// sum stays in the low scratch band.
fn harvest_page(i: usize) -> u64
{
    (i as u64).wrapping_mul(PAGE_SIZE).wrapping_add(HARVEST_VA)
}

/// Harvest the [`HARVEST_PAGES`] pages and the unmapped page after them,
/// returning the call's count and the bitmap (bit `i` of byte `i / 8`).
fn harvest(ctx: &TestContext) -> Result<(u64, [u8; 2]), i64>
{
    const SPAN: u64 = HARVEST_PAGES as u64 + 1;
    let mut bitmap = [0u8; 2];
    let count = syscall::aspace_harvest(ctx.aspace_cap, HARVEST_VA, SPAN, &mut bitmap)?;
    Ok((count, bitmap))
}

/// The bitmap that reports exactly the pages `pages`.
fn bitmap_of(pages: &[usize]) -> [u8; 2]
{
    let mut bitmap = [0u8; 2];
    for &page in pages
    {
        if let Some(byte) = bitmap.get_mut(page / 8)
        {
            *byte |= 1 << (page % 8);
        }
    }
    bitmap
}

/// Store to each harvest page of `pages`, with no branch on a page's index,
/// so no access to another page is speculated.
fn store(pages: &[usize])
{
    for &page in pages
    {
        let ptr = harvest_page(page) as *mut u8;
        // SAFETY: the page is mapped writable by `HarvestPages` and holds no
        // Rust object; any byte is valid there.
        unsafe { ptr.write_volatile(0x5A) };
    }
}

/// Load from each harvest page of `pages`, as [`store`] does.
fn load(pages: &[usize])
{
    for &page in pages
    {
        let ptr = harvest_page(page) as *const u8;
        // SAFETY: as for `store`; the read is volatile through a raw pointer.
        let _ = unsafe { ptr.read_volatile() };
    }
}

/// `SYS_ASPACE_HARVEST` reports and clears the accessed bit of each mapped
/// page, and reads an unmapped page as clear.
///
/// A leaf the kernel installs reads accessed, so the first harvest reports
/// every mapped page and the second none. A load or store of a subset then
/// sets exactly its bits, and so does a touch of other pages after a third
/// harvest: on riscv64 under Svade each touch of a page whose A bit was
/// harvested faults into the kernel, which sets A and retries (ktest's thread
/// has no fault handler, so an emulation that failed would kill it). Each page
/// is touched while no translation of it is cached, since the harvest flushes
/// no TLB entry and a cached one would complete a touch without setting A.
pub fn aspace_harvest_reports_touched_pages(ctx: &TestContext) -> TestResult
{
    let _pages = HarvestPages::map(ctx, "aspace_harvest_reports_touched_pages: map failed")?;

    let all: [usize; HARVEST_PAGES] = core::array::from_fn(|i| i);
    if harvest(ctx) != Ok((HARVEST_PAGES as u64, bitmap_of(&all)))
    {
        return Err("aspace_harvest: freshly mapped pages should all read accessed");
    }
    if harvest(ctx) != Ok((0, [0, 0]))
    {
        return Err("aspace_harvest: a second harvest should report no page");
    }

    store(&[1, 6]);
    load(&[4]);
    if harvest(ctx) != Ok((3, bitmap_of(&[1, 4, 6])))
    {
        return Err("aspace_harvest: the bitmap should report exactly the touched pages");
    }

    store(&[0]);
    load(&[7]);
    if harvest(ctx) != Ok((2, bitmap_of(&[0, 7])))
    {
        return Err("aspace_harvest: a touch after a harvest should set the page's bit again");
    }
    Ok(())
}

/// `SYS_ASPACE_HARVEST` refuses a bad range, a bad bitmap and a cap without
/// the Map right, with the error `core/kernel/docs/syscalls.md` names.
pub fn aspace_harvest_refusals(ctx: &TestContext) -> TestResult
{
    const ARG: Result<u64, i64> = Err(SyscallError::InvalidArgument as i64);
    const ADDR: Result<u64, i64> = Err(SyscallError::InvalidAddress as i64);
    let mut bitmap = [0u8; 513];
    let aspace = ctx.aspace_cap;

    if syscall::aspace_harvest(aspace, HARVEST_VA, 0, &mut bitmap) != ARG
    {
        return Err("aspace_harvest of zero pages should fail with InvalidArgument");
    }
    if syscall::aspace_harvest(
        aspace,
        HARVEST_VA,
        syscall::MAX_HARVEST_PAGES + 1,
        &mut bitmap,
    ) != ARG
    {
        return Err("aspace_harvest above MAX_HARVEST_PAGES should fail with InvalidArgument");
    }
    if syscall::aspace_harvest(aspace, HARVEST_VA + 1, 1, &mut bitmap) != ADDR
    {
        return Err("aspace_harvest at an unaligned address should fail with InvalidAddress");
    }
    if syscall::aspace_harvest(aspace, 0xFFFF_FFFF_8000_0000, 1, &mut bitmap) != ADDR
    {
        return Err("aspace_harvest in the kernel half should fail with InvalidAddress");
    }
    if syscall::aspace_harvest(aspace, USER_VA_FLOOR - PAGE_SIZE, 1, &mut bitmap) != ADDR
    {
        return Err("aspace_harvest below USER_VA_FLOOR should fail with InvalidAddress");
    }
    // SAFETY: a null bitmap, which the kernel refuses before it changes a bit.
    if unsafe { syscall::aspace_harvest_raw(aspace, HARVEST_VA, 1, core::ptr::null_mut(), 0) }
        != ADDR
    {
        return Err("aspace_harvest into a null bitmap should fail with InvalidAddress");
    }
    let kernel_bitmap = 0xFFFF_FFFF_8000_0000u64 as *mut u8;
    // SAFETY: a kernel-half bitmap, which the kernel refuses before it changes
    // a bit.
    if unsafe { syscall::aspace_harvest_raw(aspace, HARVEST_VA, 1, kernel_bitmap, 0) } != ADDR
    {
        return Err("aspace_harvest into a kernel-half bitmap should fail with InvalidAddress");
    }

    // A cap without the Map right, and a cap of another type.
    let hold_only = cap_derive(aspace, syscall_abi::RIGHTS_AS_HOLD)
        .map_err(|_| "aspace_harvest_refusals: cap_derive failed")?;
    let no_map = syscall::aspace_harvest(hold_only, HARVEST_VA, 1, &mut bitmap);
    cap_delete(hold_only).ok();
    if no_map != Err(SyscallError::InsufficientRights as i64)
    {
        return Err("aspace_harvest through a cap without Map should fail with InsufficientRights");
    }
    if syscall::aspace_harvest(ctx.memory_base, HARVEST_VA, 1, &mut bitmap)
        != Err(SyscallError::InvalidCapability as i64)
    {
        return Err("aspace_harvest through a Memory cap should fail with InvalidCapability");
    }
    Ok(())
}

/// A harvest whose bitmap copy-out faults, with no fault handler to resolve
/// it, fails with `InvalidAddress` before it clears any accessed bit: the
/// next harvest reports the pages the failed one read.
pub fn aspace_harvest_bitmap_fault_clears_nothing(ctx: &TestContext) -> TestResult
{
    let _pages = HarvestPages::map(
        ctx,
        "aspace_harvest_bitmap_fault_clears_nothing: map failed",
    )?;
    harvest(ctx).map_err(|_| "aspace_harvest_bitmap_fault_clears_nothing: first harvest failed")?;

    store(&[2, 3]);
    // The page after the mapped ones is never mapped.
    let unmapped = harvest_page(HARVEST_PAGES) as *mut u8;
    // SAFETY: the bitmap names an unmapped scratch page; the copy-out faults
    // and, with no handler bound, the kernel refuses the call.
    let faulted = unsafe {
        syscall::aspace_harvest_raw(
            ctx.aspace_cap,
            HARVEST_VA,
            HARVEST_PAGES as u64,
            unmapped,
            0,
        )
    };
    if faulted != Err(SyscallError::InvalidAddress as i64)
    {
        return Err("aspace_harvest into an unmapped bitmap should fail with InvalidAddress");
    }
    if harvest(ctx) != Ok((2, bitmap_of(&[2, 3])))
    {
        return Err("aspace_harvest: a failed copy-out should leave the accessed bits set");
    }
    Ok(())
}

/// A kernel copy into a page whose accessed bit a harvest cleared succeeds
/// and sets the bit: on riscv64 under Svade the copy's fault is resolved in
/// the kernel's copy path, never refused.
pub fn aspace_harvest_kernel_copy_sets_accessed(ctx: &TestContext) -> TestResult
{
    const LEN: usize = 32;
    let _pages = HarvestPages::map(ctx, "aspace_harvest_kernel_copy_sets_accessed: map failed")?;
    harvest(ctx).map_err(|_| "aspace_harvest_kernel_copy_sets_accessed: harvest failed")?;

    // SAFETY: the span lies on a mapped, writable scratch page that holds no
    // Rust object.
    let copied = unsafe { syscall::getrandom_raw(harvest_page(5) as *mut u8, LEN) };
    if copied != Ok(LEN as u64)
    {
        return Err("getrandom into a page with A cleared should succeed");
    }
    if harvest(ctx) != Ok((1, bitmap_of(&[5])))
    {
        return Err("aspace_harvest: the kernel copy should set the page's accessed bit");
    }
    Ok(())
}

// ── 64 KiB NAPOT groups ──────────────────────────────────────────────────────

/// Scratch VA (crate docs § Scratch VAs) of the NAPOT tests' group: 64 KiB
/// aligned, so the 16 pages of a 64 KiB-aligned physical run mapped there
/// form one group. The page after the group stays unmapped.
const NAPOT_VA: u64 = 0x1_9400_0000;

/// Scratch VA of a second mapping of the group's frames, one page past a
/// 64 KiB boundary, so its pages never form a group: each reaches its frame
/// through a translation of its own.
const NAPOT_ALIAS_VA: u64 = 0x1_9500_1000;

/// Pages of one 64 KiB group.
const NAPOT_PAGES: usize = 16;

/// Bytes of one 64 KiB group.
const NAPOT_BYTES: u64 = 0x1_0000;

/// The offset bits of an address within its 64 KiB group.
const NAPOT_OFFSET_MASK: u64 = 0xFFFF;

/// Whether the kernel coalesces a group into one translation: on riscv64,
/// whose kernel requires Svnapot of every hart.
const NAPOT_COALESCES: bool = cfg!(target_arch = "riscv64");

/// [`NAPOT_PAGES`] frames from a 64 KiB-aligned physical address, each tagged
/// ([`napot_frame_tag`]), split off the top of `memory_base` and merged back by
/// [`NapotRun::release`].
struct NapotRun
{
    cap: u64,
}

impl NapotRun
{
    /// Split the run off `memory_base`, with whatever lies above it, and tag its
    /// frames.
    fn split(ctx: &TestContext, case: &'static str) -> Result<Self, &'static str>
    {
        let base = cap_info(ctx.memory_base, CAP_INFO_MEMORY_PHYS_BASE).map_err(|_| case)?;
        let end = base.checked_add(memory_size(ctx.memory_base)).ok_or(case)?;
        let phys = end.checked_sub(NAPOT_BYTES).ok_or(case)? & !NAPOT_OFFSET_MASK;
        let keep = phys
            .checked_sub(base)
            .filter(|&keep| keep > 0)
            .ok_or(case)?;
        let cap = syscall::memory_split(ctx.memory_base, keep).map_err(|_| case)?;
        let run = NapotRun { cap };
        for i in 0..NAPOT_PAGES
        {
            // SAFETY: the run is typed RAM just split off `memory_base` and
            // mapped nowhere, so it holds no Rust object.
            if unsafe { tag_frame(cap, i as u64, napot_frame_tag(i)) }.is_err()
            {
                run.release(ctx, case)?;
                return Err(case);
            }
        }
        Ok(run)
    }

    /// Merge the run back into `memory_base`; every mapping of it is gone.
    fn release(self, ctx: &TestContext, case: &'static str) -> TestResult
    {
        syscall::memory_merge(ctx.memory_base, self.cap).map_err(|_| case)
    }

    /// Map pages `first..first + count` of the run at the same pages from
    /// `va` in `aspace`, writable.
    ///
    /// # Safety
    /// `va` is a scratch VA (crate docs § Scratch VAs) when `aspace` is
    /// ktest's own.
    unsafe fn map(&self, aspace: u64, va: u64, first: usize, count: usize) -> Result<(), i64>
    {
        // SAFETY: the caller's contract.
        unsafe {
            mem_map(
                self.cap,
                aspace,
                napot_page(va, first),
                first as u64,
                count as u64,
                MAP_WRITABLE,
            )
        }
    }
}

/// Page `i` from `base`; `i` is at most [`NAPOT_PAGES`], so the sum stays
/// in the scratch band or the run.
fn napot_page(base: u64, i: usize) -> u64
{
    (i as u64).wrapping_mul(PAGE_SIZE).wrapping_add(base)
}

/// Harvest `pages` pages from the group's page `first`, returning the
/// call's count and the bitmap (bit `i` for page `first + i`).
fn napot_harvest(aspace: u64, first: usize, pages: usize) -> Result<(u64, [u8; 3]), i64>
{
    let mut bitmap = [0u8; 3];
    let count = syscall::aspace_harvest(
        aspace,
        napot_page(NAPOT_VA, first),
        pages as u64,
        &mut bitmap,
    )?;
    Ok((count, bitmap))
}

/// Harvest the group and the unmapped page after it.
fn napot_harvest_group(ctx: &TestContext) -> Result<(u64, [u8; 3]), i64>
{
    napot_harvest(ctx.aspace_cap, 0, NAPOT_PAGES + 1)
}

/// The harvest that reports exactly `pages`.
fn napot_report(pages: &[usize]) -> (u64, [u8; 3])
{
    let mut bitmap = [0u8; 3];
    for &page in pages
    {
        if let Some(byte) = bitmap.get_mut(page / 8)
        {
            *byte |= 1 << (page % 8);
        }
    }
    (pages.len() as u64, bitmap)
}

/// The harvest of a coalesced group after a touch of `pages`: every page of
/// the group where the kernel coalesces it, since a hart may set A on any
/// alias, else `pages` alone.
fn napot_group_report(pages: &[usize]) -> (u64, [u8; 3])
{
    const ALL: [usize; NAPOT_PAGES] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
    if NAPOT_COALESCES && !pages.is_empty()
    {
        napot_report(&ALL)
    }
    else
    {
        napot_report(pages)
    }
}

/// Store `value` to the first byte of page `i` from `va`.
fn napot_store(va: u64, i: usize, value: u8)
{
    let ptr = napot_page(va, i) as *mut u8;
    // SAFETY: the page is mapped writable by the calling test and holds no
    // Rust object; any byte is valid there.
    unsafe { ptr.write_volatile(value) };
}

/// Load the first byte of page `i` from `va`.
fn napot_load(va: u64, i: usize) -> u8
{
    let ptr = napot_page(va, i) as *const u8;
    // SAFETY: as for `napot_store`; the read is volatile through a raw pointer.
    unsafe { ptr.read_volatile() }
}

/// The tag [`NapotRun::split`] writes into the run's frame `i`.
fn napot_frame_tag(i: usize) -> u64
{
    0x4E41_0000 | i as u64
}

/// Whether each mapped page of the group shows its own frame of the run,
/// `except` the page given; that one is not checked.
fn napot_translates(ctx: &TestContext, except: Option<usize>) -> bool
{
    (0..NAPOT_PAGES)
        .filter(|&i| Some(i) != except)
        .all(|i| frame_tag(ctx.thread_cap, napot_page(NAPOT_VA, i)) == Ok(napot_frame_tag(i)))
}

/// Unmap the group and its alias from ktest's address space, both always.
fn napot_unmap_all(ctx: &TestContext) -> Result<(), i64>
{
    // SAFETY: both spans are scratch VAs (crate docs § Scratch VAs), and no
    // Rust reference into them is live.
    let group = unsafe { mem_unmap(ctx.aspace_cap, NAPOT_VA, NAPOT_PAGES as u64) };
    // SAFETY: as above.
    let alias = unsafe { mem_unmap(ctx.aspace_cap, NAPOT_ALIAS_VA, NAPOT_PAGES as u64) };
    group.and(alias)
}

/// Sixteen pages of a 64 KiB-aligned physical run mapped at a 64 KiB-aligned
/// VA form one group: on riscv64 a touch of one page reads as a touch of the
/// whole group, on x86-64 of that page alone, and each page reaches its own
/// frame (core/kernel/docs/memory-internals.md § NAPOT Contiguity (RISC-V)).
///
/// The group's fresh leaves read accessed, and a harvest clears them without
/// demoting the group. A span that cuts the group reads the group and clears
/// none of its members, since a hart may have recorded an access to a page
/// outside the span on a member inside it: an over-report and never an
/// under-report (core/kernel/docs/syscalls.md § `SYS_ASPACE_HARVEST`). Each page is touched while no translation of it
/// is cached, as [`aspace_harvest_reports_touched_pages`] does; the bytes
/// are checked last, through a mapping of the same frames that never forms a
/// group.
pub fn napot_group_coalesces(ctx: &TestContext) -> TestResult
{
    const CASE: &str = "mm::napot_group_coalesces: setup failed";
    let run = NapotRun::split(ctx, CASE)?;
    let result = napot_coalesce_case(ctx, &run);
    let unmapped = napot_unmap_all(ctx);
    let released = run.release(ctx, CASE);
    result?;
    unmapped.map_err(|_| "mm::napot_group_coalesces: mem_unmap failed")?;
    released
}

/// [`napot_group_coalesces`]'s checks on `run`.
fn napot_coalesce_case(ctx: &TestContext, run: &NapotRun) -> TestResult
{
    const MAP_FAILED: &str = "mm::napot_group_coalesces: mem_map failed";
    const HALF: [usize; NAPOT_PAGES / 2] = [0, 1, 2, 3, 4, 5, 6, 7];
    let all: [usize; NAPOT_PAGES] = core::array::from_fn(|i| i);
    // SAFETY: `NAPOT_VA` is a scratch VA (crate docs § Scratch VAs).
    unsafe { run.map(ctx.aspace_cap, NAPOT_VA, 0, NAPOT_PAGES) }.map_err(|_| MAP_FAILED)?;
    // SAFETY: `NAPOT_ALIAS_VA` is a scratch VA (crate docs § Scratch VAs).
    unsafe { run.map(ctx.aspace_cap, NAPOT_ALIAS_VA, 0, NAPOT_PAGES) }.map_err(|_| MAP_FAILED)?;
    if !napot_translates(ctx, None)
    {
        return Err("mm::napot_group_coalesces: a page does not translate to its own frame");
    }
    if napot_harvest_group(ctx) != Ok(napot_report(&all))
    {
        return Err("mm::napot_group_coalesces: the group's fresh pages should read accessed");
    }
    if napot_harvest_group(ctx) != Ok(napot_report(&[]))
    {
        return Err("mm::napot_group_coalesces: a second harvest should report no page");
    }

    napot_store(NAPOT_VA, 3, 0x33);
    if napot_harvest_group(ctx) != Ok(napot_group_report(&[3]))
    {
        return Err("mm::napot_group_coalesces: a touch should read as a touch of the group");
    }

    // Two spans that cut the group between them cover it: each reads the
    // group, and neither clears a member.
    napot_store(NAPOT_VA, 0, 0x30);
    let (low, high) = if NAPOT_COALESCES
    {
        (napot_report(&HALF), napot_report(&HALF))
    }
    else
    {
        (napot_report(&[0]), napot_report(&[]))
    };
    if napot_harvest(ctx.aspace_cap, 0, HALF.len()) != Ok(low)
        || napot_harvest(ctx.aspace_cap, HALF.len(), HALF.len()) != Ok(high)
    {
        return Err("mm::napot_group_coalesces: a span that cuts the group should read the group");
    }
    let whole = if NAPOT_COALESCES
    {
        napot_group_report(&[0])
    }
    else
    {
        napot_report(&[])
    };
    if napot_harvest_group(ctx) != Ok(whole)
    {
        return Err("mm::napot_group_coalesces: a span that cuts the group should clear no member");
    }
    if napot_harvest_group(ctx) != Ok(napot_report(&[]))
    {
        return Err("mm::napot_group_coalesces: a harvest of the whole group should clear it");
    }

    let tag = |i: usize| u8::try_from(i).map_or(0, |i| 0x40 | i);
    for i in all
    {
        napot_store(NAPOT_ALIAS_VA, i, tag(i));
    }
    if !all.iter().all(|&i| napot_load(NAPOT_VA, i) == tag(i))
    {
        return Err("mm::napot_group_coalesces: a page of the group reads another frame");
    }
    Ok(())
}

/// A writer that makes one page of a group diverge demotes the group, and a
/// writer that makes it whole again re-forms it: a partial unmap, a protect
/// of one page and back, and a remap of one page to another frame and back.
/// After each step every page translates to its frame, and a touch of one
/// page reads as that page alone while the group is demoted and as the
/// group once it is whole (core/kernel/docs/memory-internals.md § NAPOT
/// Contiguity (RISC-V)). Each touch is of a page not touched before.
pub fn napot_group_demotes_and_reforms(ctx: &TestContext) -> TestResult
{
    const CASE: &str = "mm::napot_group_demotes_and_reforms: setup failed";
    let run = NapotRun::split(ctx, CASE)?;
    let frame = crate::frame_pool::alloc().ok_or(CASE);
    let result = frame.and_then(|frame| napot_demote_case(ctx, &run, frame));
    let unmapped = napot_unmap_all(ctx);
    if let Ok(frame) = frame
        && cap_info_memory_mappings(frame, 0, 1) == Ok(0)
    {
        // SAFETY: the kernel reports no address space maps the frame.
        unsafe { crate::frame_pool::free(frame) };
    }
    let released = run.release(ctx, CASE);
    result?;
    unmapped.map_err(|_| "mm::napot_group_demotes_and_reforms: mem_unmap failed")?;
    released
}

/// [`napot_group_demotes_and_reforms`]'s checks on `run`, with `frame` a
/// pool frame for the remap.
fn napot_demote_case(ctx: &TestContext, run: &NapotRun, frame: u64) -> TestResult
{
    const FAIL: &str = "mm::napot_group_demotes_and_reforms: a call failed";
    /// The tag of `frame`, which no frame of the run has.
    const OTHER_TAG: u64 = 0x4F54;
    let aspace = ctx.aspace_cap;
    // Clears the group's accessed bits, and checks that nothing set one since.
    let cleared = || {
        napot_harvest_group(ctx).map_err(|_| FAIL)?;
        (napot_harvest_group(ctx) == Ok(napot_report(&[])))
            .then_some(())
            .ok_or("mm::napot_group_demotes_and_reforms: a harvest left a page accessed")
    };
    let touched = |page: usize, expected: (u64, [u8; 3]), err: &'static str| {
        napot_store(NAPOT_VA, page, 0x50);
        (napot_harvest_group(ctx) == Ok(expected))
            .then_some(())
            .ok_or(err)
    };
    // SAFETY: `NAPOT_VA` is a scratch VA (crate docs § Scratch VAs).
    unsafe { run.map(aspace, NAPOT_VA, 0, NAPOT_PAGES) }.map_err(|_| FAIL)?;
    cleared()?;

    // A partial unmap.
    // SAFETY: as above; no Rust reference into the page is live.
    unsafe { mem_unmap(aspace, napot_page(NAPOT_VA, 5), 1) }.map_err(|_| FAIL)?;
    if is_mapped(ctx.thread_cap, napot_page(NAPOT_VA, 5))? || !napot_translates(ctx, Some(5))
    {
        return Err("mm::napot_group_demotes_and_reforms: a partial unmap changed another page");
    }
    touched(
        9,
        napot_report(&[9]),
        "mm::napot_group_demotes_and_reforms: a partially unmapped group still reads as one",
    )?;
    // SAFETY: as above.
    unsafe { run.map(aspace, NAPOT_VA, 5, 1) }.map_err(|_| FAIL)?;
    cleared()?;
    touched(
        11,
        napot_group_report(&[11]),
        "mm::napot_group_demotes_and_reforms: a group mapped whole again does not read as one",
    )?;

    // A protect of one page, and back.
    // SAFETY: as above; the page holds no Rust object a read-only page refuses.
    unsafe { syscall::mem_protect(run.cap, aspace, napot_page(NAPOT_VA, 7), 1, MAP_READ) }
        .map_err(|_| FAIL)?;
    cleared()?;
    touched(
        12,
        napot_report(&[12]),
        "mm::napot_group_demotes_and_reforms: a group with one page protected still reads as one",
    )?;
    // SAFETY: as above.
    unsafe { syscall::mem_protect(run.cap, aspace, napot_page(NAPOT_VA, 7), 1, MAP_WRITABLE) }
        .map_err(|_| FAIL)?;
    cleared()?;
    touched(
        13,
        napot_group_report(&[13]),
        "mm::napot_group_demotes_and_reforms: a group protected back does not read as one",
    )?;

    // A remap of one page to another frame, and back.
    // SAFETY: the frame came from the pool, so it holds no Rust object.
    unsafe { tag_frame(frame, 0, OTHER_TAG) }.map_err(|_| FAIL)?;
    // SAFETY: as above; no Rust reference into the page is live.
    unsafe { mem_map(frame, aspace, napot_page(NAPOT_VA, 2), 0, 1, MAP_WRITABLE) }
        .map_err(|_| FAIL)?;
    if frame_tag(ctx.thread_cap, napot_page(NAPOT_VA, 2)) != Ok(OTHER_TAG)
        || !napot_translates(ctx, Some(2))
    {
        return Err("mm::napot_group_demotes_and_reforms: a remap changed another page");
    }
    cleared()?;
    touched(
        14,
        napot_report(&[14]),
        "mm::napot_group_demotes_and_reforms: a group with one page remapped still reads as one",
    )?;
    // SAFETY: as above.
    unsafe { run.map(aspace, NAPOT_VA, 2, 1) }.map_err(|_| FAIL)?;
    if !napot_translates(ctx, None)
    {
        return Err("mm::napot_group_demotes_and_reforms: a page does not translate to its frame");
    }
    cleared()?;
    touched(
        15,
        napot_group_report(&[15]),
        "mm::napot_group_demotes_and_reforms: a group remapped back does not read as one",
    )
}

/// A group forms whichever way its pages are mapped, and a map call that
/// covers a whole group leaves what the page-by-page loop leaves
/// (core/kernel/docs/memory-internals.md § NAPOT Contiguity (RISC-V)): 16
/// one-page calls form it after the fact, a whole-group call over a group
/// one page of which is already mapped maps it page by page and forms it, and
/// a whole-group call in an address space with no page-table frame left fails
/// with no page of the group mapped and no frame counted.
pub fn napot_group_map_paths(ctx: &TestContext) -> TestResult
{
    const CASE: &str = "mm::napot_group_map_paths: setup failed";
    let run = NapotRun::split(ctx, CASE)?;
    let result = napot_map_paths_case(ctx, &run).and_then(|()| napot_map_failure_case(ctx, &run));
    let unmapped = napot_unmap_all(ctx);
    let released = run.release(ctx, CASE);
    result?;
    unmapped.map_err(|_| "mm::napot_group_map_paths: mem_unmap failed")?;
    released
}

/// [`napot_group_map_paths`]'s two mapped paths on `run`, in ktest's own
/// address space.
fn napot_map_paths_case(ctx: &TestContext, run: &NapotRun) -> TestResult
{
    const FAIL: &str = "mm::napot_group_map_paths: a call failed";
    let aspace = ctx.aspace_cap;
    let formed = |page: usize, err: &'static str| {
        napot_harvest_group(ctx).map_err(|_| FAIL)?;
        if !napot_translates(ctx, None)
        {
            return Err("mm::napot_group_map_paths: a page does not translate to its own frame");
        }
        napot_store(NAPOT_VA, page, 0x60);
        (napot_harvest_group(ctx) == Ok(napot_group_report(&[page])))
            .then_some(())
            .ok_or(err)
    };

    for i in 0..NAPOT_PAGES
    {
        // SAFETY: `NAPOT_VA` is a scratch VA (crate docs § Scratch VAs).
        unsafe { run.map(aspace, NAPOT_VA, i, 1) }.map_err(|_| FAIL)?;
    }
    formed(
        4,
        "mm::napot_group_map_paths: a group mapped one page per call does not read as one",
    )?;

    // SAFETY: as above; no Rust reference into the group is live.
    unsafe { mem_unmap(aspace, NAPOT_VA, NAPOT_PAGES as u64) }.map_err(|_| FAIL)?;
    // SAFETY: as above.
    unsafe { run.map(aspace, NAPOT_VA, 6, 1) }.map_err(|_| FAIL)?;
    // SAFETY: as above.
    unsafe { run.map(aspace, NAPOT_VA, 0, NAPOT_PAGES) }.map_err(|_| FAIL)?;
    formed(
        8,
        "mm::napot_group_map_paths: a group mapped whole over a mapped page does not read as one",
    )?;
    // SAFETY: as above.
    unsafe { mem_unmap(aspace, NAPOT_VA, NAPOT_PAGES as u64) }.map_err(|_| FAIL)
}

/// [`napot_group_map_paths`]'s failed whole-group call: in a new address
/// space whose page-table pool one-page maps at successive 1 GiB regions
/// have drained, a call mapping `run` as a group in a region none of them
/// reached needs a page-table frame, and fails with nothing of the group left.
fn napot_map_failure_case(ctx: &TestContext, run: &NapotRun) -> TestResult
{
    const FAIL: &str = "mm::napot_group_map_paths: a failure case call failed";
    const OUT_OF_MEMORY: i64 = SyscallError::OutOfMemory as i64;
    /// One-page maps tried before the pool must be drained; the pool of a
    /// four-page donation backs at most two.
    const PROBES: u64 = 16;
    const GIB: u64 = 1 << 30;
    let frame = crate::frame_pool::alloc().ok_or(FAIL)?;
    let checked = cap_create_aspace(ctx.memory_base, 4)
        .map_err(|_| FAIL)
        .and_then(|other| {
            let drained = (1..=PROBES).any(|k| {
                // SAFETY: `other` is an address space this test created, which
                // runs nothing of ktest's.
                let probe = unsafe {
                    mem_map(
                        frame,
                        other,
                        NAPOT_VA.wrapping_add(k.wrapping_mul(GIB)),
                        0,
                        1,
                        MAP_WRITABLE,
                    )
                };
                probe == Err(OUT_OF_MEMORY)
            });
            // SAFETY: as above.
            let group = unsafe { run.map(other, NAPOT_VA, 0, NAPOT_PAGES) };
            let none_mapped = SpaceView::new(ctx, other).and_then(|view| {
                for i in 0..NAPOT_PAGES
                {
                    if view.is_mapped(napot_page(NAPOT_VA, i))?
                    {
                        return Ok(false);
                    }
                }
                Ok(true)
            });
            let counted = cap_info_memory_mappings(run.cap, 0, NAPOT_PAGES as u64);
            let deleted = cap_delete(other).map_err(|_| FAIL);
            if !drained
            {
                return Err("mm::napot_group_map_paths: the page-table pool never drained");
            }
            deleted?;
            if group != Err(OUT_OF_MEMORY) || !none_mapped? || counted != Ok(0)
            {
                return Err(
                    "mm::napot_group_map_paths: a whole-group map with no page-table frame left \
                     did not fail with OutOfMemory, or left a page mapped or a frame counted",
                );
            }
            Ok(())
        });
    // SAFETY: the address space the frame was mapped into is deleted, or was
    // never created.
    unsafe { crate::frame_pool::free(frame) };
    checked
}

/// The frame map counts each page of a group as one leaf, through a partial
/// unmap and a remap of it, and an address space's teardown releases every
/// page of a group it maps (core/kernel/docs/memory-internals.md § Frame Map
/// Table).
pub fn napot_group_teardown_releases_frames(ctx: &TestContext) -> TestResult
{
    const CASE: &str = "mm::napot_group_teardown_releases_frames: setup failed";
    let run = NapotRun::split(ctx, CASE)?;
    let result = napot_teardown_case(ctx, &run);
    let released = if cap_info_memory_mappings(run.cap, 0, NAPOT_PAGES as u64) == Ok(0)
    {
        run.release(ctx, CASE)
    }
    else
    {
        Err("mm::napot_group_teardown_releases_frames: the run stays mapped")
    };
    result?;
    released
}

/// [`napot_group_teardown_releases_frames`]'s checks on `run`.
fn napot_teardown_case(ctx: &TestContext, run: &NapotRun) -> TestResult
{
    let other = cap_create_aspace(ctx.memory_base, 8).map_err(|_| NAPOT_TEARDOWN_FAIL)?;
    let counts = napot_counts_in(run, other);
    cap_delete(other).map_err(|_| NAPOT_TEARDOWN_FAIL)?;
    let after = napot_mappings(run)?;
    if counts? != [16, 15, 16] || after != 0
    {
        return Err(
            "mm::napot_group_teardown_releases_frames: the counts did not follow the group \
             (16, 15, 16, then 0 after teardown)",
        );
    }
    Ok(())
}

/// [`napot_group_teardown_releases_frames`]'s error for a call that failed.
const NAPOT_TEARDOWN_FAIL: &str = "mm::napot_group_teardown_releases_frames: a call failed";

/// The user leaves naming a frame of `run`, over all its pages.
fn napot_mappings(run: &NapotRun) -> Result<u64, &'static str>
{
    cap_info_memory_mappings(run.cap, 0, NAPOT_PAGES as u64).map_err(|_| NAPOT_TEARDOWN_FAIL)
}

/// Map `run` as a group in `other`, unmap one page and map it again,
/// returning the run's mappings count after each step.
fn napot_counts_in(run: &NapotRun, other: u64) -> Result<[u64; 3], &'static str>
{
    // SAFETY: `other` is an address space this test created, which runs
    // nothing of ktest's.
    unsafe { run.map(other, NAPOT_VA, 0, NAPOT_PAGES) }.map_err(|_| NAPOT_TEARDOWN_FAIL)?;
    let whole = napot_mappings(run)?;
    // SAFETY: as above.
    unsafe { mem_unmap(other, napot_page(NAPOT_VA, 4), 1) }.map_err(|_| NAPOT_TEARDOWN_FAIL)?;
    let partial = napot_mappings(run)?;
    // SAFETY: as above.
    unsafe { run.map(other, NAPOT_VA, 4, 1) }.map_err(|_| NAPOT_TEARDOWN_FAIL)?;
    Ok([whole, partial, napot_mappings(run)?])
}
