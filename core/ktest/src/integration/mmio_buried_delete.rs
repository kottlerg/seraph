// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/mmio_buried_delete.rs

//! Integration: the delete of an `Mmio` capability that a derive took out for a
//! revoke unmaps what was mapped through it.
//!
//! Derives `held` from the `Mmio` capability for a side-effect-free register
//! page (`crate::arch::MMIO_PROBE_PHYS`), and from `held` first `granted`, which
//! it maps, then as many others as one call of a revoke frees. That call leaves
//! `granted`, the first derived, and answers `Interrupted`. The next derive buries
//! `granted`: no handle resolves to it, but its slot, and so the mapping, waits
//! for whoever frees it ([core/kernel/docs/capability-internals.md § Unfinished
//! Revokes](../../../kernel/docs/capability-internals.md#unfinished-revokes)).
//! The delete of `granted` must return with the page unmapped, whether it frees
//! the slot itself or the kernel's reaper, on another CPU, has taken it. Which of
//! the two happens is a race, so the case is repeated.

use init_protocol::{CapType, InitInfo};
use syscall::{cap_delete, cap_derive, cap_revoke, cap_revoke_all, mmio_map};
use syscall_abi::{RIGHTS_ALL, SyscallError};

use crate::unit::teardown_windows::Owned;
use crate::{TestContext, TestResult};

/// Mapping VA, distinct from every other test's mapping window.
const PROBE_VA: u64 = 0x1_5F00_0000;

/// `Mmio` capabilities one call of a revoke frees: the kernel's
/// `MAX_REVOKE_EDITS` over its `DEVICE_EDITS`.
const BATCH: u32 = 256 / 16;

/// Repeats of the case.
const ROUNDS: u32 = 32;

pub fn run(ctx: &TestContext) -> TestResult
{
    // SAFETY: the kernel maps the read-only InitInfo page at init_info_va for
    // ktest's lifetime.
    let info = unsafe { &*(ctx.init_info_va as *const InitInfo) };
    let Some(boot_cap) = crate::init_info::descriptors(info)
        .iter()
        .find(|d| d.cap_type == CapType::Mmio && d.aux0 == crate::arch::MMIO_PROBE_PHYS)
        .map(|d| d.slot)
    else
    {
        crate::log("integration::mmio_buried_delete SKIP (no probe Mmio cap)");
        return Ok(());
    };
    for _ in 0..ROUNDS
    {
        let held = Owned(derived(boot_cap)?);
        let outcome = round(ctx, held.0);
        cap_revoke_all(held.0)
            .map_err(|_| "integration::mmio_buried_delete: cap_revoke_all(held) failed")?;
        outcome?;
    }
    Ok(())
}

/// A capability derived from `from`.
fn derived(from: u64) -> Result<u64, &'static str>
{
    cap_derive(from, RIGHTS_ALL).map_err(|_| "integration::mmio_buried_delete: cap_derive failed")
}

/// One buried capability deleted. The caller revokes `held`.
fn round(ctx: &TestContext, held: u64) -> TestResult
{
    let granted = derived(held)?;
    // SAFETY: the page is a scratch VA (crate docs § Scratch VAs), holding no
    // Rust object or IPC page of ktest; nothing reads the mapping, so no
    // reference to it exists (`mmio_map` § Safety).
    unsafe { mmio_map(ctx.aspace_cap, granted, PROBE_VA, 0) }
        .map_err(|_| "integration::mmio_buried_delete: mmio_map failed")?;
    for _ in 0..BATCH
    {
        // Its handle is not kept: the revoke frees it.
        derived(held)?;
    }
    if cap_revoke(held) != Err(SyscallError::Interrupted as i64)
    {
        return Err("integration::mmio_buried_delete: the revoke did not answer Interrupted");
    }
    if !crate::page_view::is_mapped(ctx.thread_cap, PROBE_VA)?
    {
        return Err("integration::mmio_buried_delete: the revoke's first call freed the mapping");
    }
    derived(held)?;
    cap_delete(granted).map_err(|_| "integration::mmio_buried_delete: cap_delete failed")?;
    if crate::page_view::is_mapped(ctx.thread_cap, PROBE_VA)?
    {
        return Err("integration::mmio_buried_delete: the mapping outlived the delete");
    }
    Ok(())
}
