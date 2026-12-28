// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/mmio_mappings_bounded.rs

//! Integration: an `Mmio` object has at most four live mappings, and all of them
//! are withdrawn with it.
//!
//! Derives `granted` from the `Mmio` capability for a side-effect-free
//! register page (`crate::arch::MMIO_PROBE_PHYS`) and maps it at [`MAPPINGS`]
//! places of ktest's address space, the most the object records
//! ([core/kernel/docs/capability-internals.md § Mmio
//! Mappings](../../../kernel/docs/capability-internals.md#mmio-mappings)).
//! Mapping a place again uses its record. A map at a fifth place returns
//! `QuotaExceeded` and maps nothing; once one of the four is unmapped, the same
//! map succeeds. Deleting `granted` must unmap every place: a mapping without
//! a record would stay after the capability is gone.

use init_protocol::{CapType, InitInfo};
use syscall::{cap_delete, cap_derive, mem_unmap, mmio_map};
use syscall_abi::SyscallError;

use crate::{TestContext, TestResult};

/// Mapping VA of the first place, distinct from every other test's mapping
/// window; place `i` is `i` pages above it.
const PLACES_VA: u64 = 0x1_5E00_0000;

/// Live mappings one object can have, the kernel's `MMIO_MAPPINGS`.
const MAPPINGS: u64 = 4;

const PAGE: u64 = 4096;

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
        crate::log("integration::mmio_mappings_bounded SKIP (no probe Mmio cap)");
        return Ok(());
    };
    let granted = cap_derive(boot_cap, syscall::RIGHTS_ALL)
        .map_err(|_| "integration::mmio_mappings_bounded: cap_derive(granted) failed")?;
    let mapped = map_all(ctx, granted);
    cap_delete(granted).map_err(|_| "integration::mmio_mappings_bounded: cap_delete failed")?;
    mapped?;
    for i in 0..=MAPPINGS
    {
        if place_mapped(ctx, i)?
        {
            return Err("integration::mmio_mappings_bounded: a mapping survived the object");
        }
    }
    Ok(())
}

/// The virtual address of place `i` of the window.
fn place_va(i: u64) -> Result<u64, &'static str>
{
    i.checked_mul(PAGE)
        .and_then(|offset| PLACES_VA.checked_add(offset))
        .ok_or("integration::mmio_mappings_bounded: place address overflows")
}

/// Whether the address space has a mapping at place `i`.
fn place_mapped(ctx: &TestContext, i: u64) -> Result<bool, &'static str>
{
    crate::page_view::is_mapped(ctx.thread_cap, place_va(i)?)
}

/// Map `granted` at place `i`.
fn map_place(ctx: &TestContext, granted: u64, i: u64) -> Result<Result<(), i64>, &'static str>
{
    let va = place_va(i)?;
    // SAFETY: the window is a scratch VA range (crate docs § Scratch VAs),
    // holding no Rust object or IPC page of ktest; nothing reads the
    // mapping, so no reference to it exists (`mmio_map` § Safety).
    Ok(unsafe { mmio_map(ctx.aspace_cap, granted, va, 0) })
}

fn map_all(ctx: &TestContext, granted: u64) -> TestResult
{
    for i in (0..MAPPINGS).chain(0..MAPPINGS)
    {
        map_place(ctx, granted, i)?
            .map_err(|_| "integration::mmio_mappings_bounded: mmio_map failed")?;
    }
    if map_place(ctx, granted, MAPPINGS)? != Err(SyscallError::QuotaExceeded as i64)
    {
        return Err("integration::mmio_mappings_bounded: a fifth live mapping was not refused");
    }
    if place_mapped(ctx, MAPPINGS)?
    {
        return Err("integration::mmio_mappings_bounded: a refused map left its page mapped");
    }
    // SAFETY: the place holds a mapping of the test's own that nothing uses.
    unsafe { mem_unmap(ctx.aspace_cap, place_va(1)?, 1) }
        .map_err(|_| "integration::mmio_mappings_bounded: mem_unmap failed")?;
    map_place(ctx, granted, MAPPINGS)?
        .map_err(|_| "integration::mmio_mappings_bounded: a map after an unmap was refused")?;
    for i in 0..=MAPPINGS
    {
        if place_mapped(ctx, i)? != (i != 1)
        {
            return Err("integration::mmio_mappings_bounded: the wrong places are mapped");
        }
    }
    Ok(())
}
