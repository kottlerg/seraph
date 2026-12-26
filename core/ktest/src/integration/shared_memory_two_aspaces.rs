// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/shared_memory_two_aspaces.rs

//! Integration: a single Memory cap is mappable into two distinct address
//! spaces, and both mappings show the same frame.
//!
//! Mints a fresh `AddressSpace` cap, then maps one Memory cap from the pool
//! both into ktest's own aspace at one VA and into the new aspace at a
//! different VA. A store through ktest's mapping must read back at the other
//! VA through a thread of the new aspace (`SYS_THREAD_READ_MEM`, by
//! [`SpaceView`]; the thread never runs).

use syscall::{MAP_WRITABLE, cap_create_aspace, cap_delete, mem_map, mem_unmap, thread_read_mem};

use crate::page_view::SpaceView;
use crate::{TestContext, TestResult};

/// Distinct VAs so the mappings don't alias each other within the same
/// aspace (we map at `VA_A` in ktest's aspace and `VA_B` in the second aspace).
const VA_A: u64 = 0x1_5800_0000;
const VA_B: u64 = 0x1_5900_0000;

pub fn run(ctx: &TestContext) -> TestResult
{
    crate::log("shared_memory_two_aspaces: starting");

    // Mint a fresh address space.
    let aspace_b = cap_create_aspace(ctx.memory_base, 8)
        .map_err(|_| "shared_memory_two_aspaces: cap_create_aspace failed")?;

    // Pull one Memory cap from the pool — backed by ktest's own RAM cap.
    let memory_cap = crate::frame_pool::alloc()
        .ok_or("shared_memory_two_aspaces: frame_pool::alloc returned None")?;

    // Map into ktest's aspace.
    // SAFETY: `VA_A` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_map(memory_cap, ctx.aspace_cap, VA_A, 0, 1, MAP_WRITABLE) }
        .map_err(|_| "shared_memory_two_aspaces: mem_map (aspace A) failed")?;

    // Map the same Memory cap into the new aspace at a different VA.
    // SAFETY: `aspace_b` is an address space this test created, not ktest's
    // own, so the call changes nothing ktest runs on.
    unsafe { mem_map(memory_cap, aspace_b, VA_B, 0, 1, MAP_WRITABLE) }
        .map_err(|_| "shared_memory_two_aspaces: mem_map (aspace B) failed")?;

    // A store through one mapping must show through the other.
    let word = 0x5EA2u64;
    // SAFETY: the page is mapped writable above, and holds no Rust object.
    unsafe { (VA_A as *mut u64).write_volatile(word) };
    let view = SpaceView::new(ctx, aspace_b)?;
    let mut seen = [0u8; 8];
    let read = thread_read_mem(view.thread(), VA_B, &mut seen);
    if read != Ok(8) || u64::from_le_bytes(seen) != word
    {
        return Err("shared_memory_two_aspaces: a store in one aspace does not show in the other");
    }
    drop(view);

    // Cleanup: unmap from both aspaces before returning the cap to the pool.
    // SAFETY: `VA_A` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_unmap(ctx.aspace_cap, VA_A, 1) }
        .map_err(|_| "shared_memory_two_aspaces: mem_unmap (A) failed")?;
    // SAFETY: `aspace_b` is an address space this test created, not ktest's
    // own, so the call changes nothing ktest runs on.
    unsafe { mem_unmap(aspace_b, VA_B, 1) }
        .map_err(|_| "shared_memory_two_aspaces: mem_unmap (B) failed")?;

    // SAFETY: memory_cap is from pool and now unmapped from both aspaces.
    unsafe { crate::frame_pool::free(memory_cap) };
    cap_delete(aspace_b).ok();
    Ok(())
}
