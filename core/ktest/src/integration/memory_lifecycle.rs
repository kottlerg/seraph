// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/memory_lifecycle.rs

//! Integration: pool frame → map → protect → unmap.
//!
//! Exercises the map / protect / unmap lifecycle as one scenario on a
//! single-page frame from the ktest frame pool, verifying the address-space
//! state (`crate::page_view`) after the map and after the unmap.
//!
//! Syscalls exercised in sequence:
//!   `mem_map` → `is_mapped` (expect mapped) → `mem_protect` (read-only) →
//!   `mem_protect` on an unmapped VA (expect failure) → `mem_unmap` →
//!   `is_mapped` (expect not mapped) → `mem_unmap` (idempotent check)

use syscall::{mem_protect, mem_unmap};

use crate::page_view::is_mapped;
use crate::{TestContext, TestResult};

const TEST_VA: u64 = 0x1_4800_0000; // Distinct from core/ktest/src/unit/mm.rs `TEST_VA`.

pub fn run(ctx: &TestContext) -> TestResult
{
    // ── 1. Allocate two frames from the pool. ────────────────────────────────
    //
    // Pool frames are single-page (`frame_pool::init` splits a tail carved
    // off the first RAM Memory cap into one-page frames), so there is no page
    // boundary to `memory_split` at. Instead, allocate two frames to test
    // map/unmap/protect.
    let mut memory_a = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("integration::memory_lifecycle: frame pool exhausted (a)")?;
    let memory_b = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        .ok_or("integration::memory_lifecycle: frame pool exhausted (b)")?;

    // Drop memory_b immediately — we only needed it to verify pool has capacity.
    drop(memory_b);

    // ── 2. Map memory_a (one page) at TEST_VA. ───────────────────────────────
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), off every
    // Rust object and IPC page of ktest.
    unsafe { memory_a.map(TEST_VA) }
        .map_err(|_| "integration::memory_lifecycle: mem_map failed")?;

    // ── 3. Verify the mapping. ────────────────────────────────────────────────
    if !is_mapped(ctx.thread_cap, TEST_VA)?
    {
        return Err("integration::memory_lifecycle: the page is not mapped after the map");
    }

    // ── 4. Change protection to read-only. ───────────────────────────────────
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_protect(memory_a.cap(), ctx.aspace_cap, TEST_VA, 1, 0) }
        .map_err(|_| "integration::memory_lifecycle: mem_protect (read-only) failed")?;

    // ── 5. Protect an unmapped VA — must fail. ────────────────────────────────
    // SAFETY: `TEST_VA + 0x10_0000` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let protect_err =
        unsafe { mem_protect(memory_a.cap(), ctx.aspace_cap, TEST_VA + 0x10_0000, 1, 0) };
    if protect_err.is_ok()
    {
        return Err("integration::memory_lifecycle: mem_protect on unmapped VA should fail");
    }

    // ── 6. Unmap the page. ────────────────────────────────────────────────────
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_unmap(ctx.aspace_cap, TEST_VA, 1) }
        .map_err(|_| "integration::memory_lifecycle: mem_unmap failed")?;

    // ── 7. Verify the page is no longer mapped. ───────────────────────────────
    if is_mapped(ctx.thread_cap, TEST_VA)?
    {
        return Err("integration::memory_lifecycle: the page is still mapped after the unmap");
    }

    // ── 8. Second unmap must be a no-op (not an error). ──────────────────────
    // SAFETY: `TEST_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_unmap(ctx.aspace_cap, TEST_VA, 1) }
        .map_err(|_| "integration::memory_lifecycle: idempotent mem_unmap failed")?;

    // FrameGuard drop unmaps (third time, also idempotent) and returns to pool.
    Ok(())
}
