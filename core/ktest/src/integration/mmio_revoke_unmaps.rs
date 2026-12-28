// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/mmio_revoke_unmaps.rs

//! Integration: revoking an `Mmio` capability unmaps what was mapped through
//! its descendants.
//!
//! Derives `held` from the `Mmio` capability for a side-effect-free register
//! page (`crate::arch::MMIO_PROBE_PHYS`), derives `granted` from `held`, and
//! maps `granted` into ktest's address space. A child thread, on another CPU
//! when there is one, reads the page's probe register in a loop, so that
//! CPU's TLB holds the translation. Revoking `held` frees `granted`, whose
//! teardown unmaps the page with a TLB shootdown before the revoke returns
//! ([docs/capability-model.md § Mmio](../../../../docs/capability-model.md#mmio)):
//! the mapping is gone, and the child's next read faults and kills it.
//!
//! The same holds when the grantee has already let go of `granted`, sent to it,
//! while the kernel's reaper has other work: it deleted the capability, or the
//! `CSpace` that holds it is dead ([`LetGo`]).
//!
//! Both derived capabilities are copies with their own objects, so the boot
//! capability and its own mappings (the riscv64 serial console's) are
//! untouched.

use core::sync::atomic::{AtomicU64, Ordering};

use init_protocol::{CapType, InitInfo};
use syscall::{cap_derive, cap_revoke_all, mmio_map, system_info};
use syscall_abi::{EXIT_FAULT_BASE, SystemInfoType};

use crate::unit::reaper::LetGo;
use crate::unit::teardown_windows::Owned;
use crate::{ChildStack, TestContext, TestResult};

/// Mapping VA, distinct from every other test's mapping window.
const PROBE_VA: u64 = 0x1_5C00_0000;

/// Poll bound (about 1 ms per poll) for the child's first read and for its
/// death; scaled past [`crate::UNSCALED_CPUS`] by [`crate::scaled_polls`].
const MAX_POLLS: u32 = 2000;

/// Reads the child completed.
static READS: AtomicU64 = AtomicU64::new(0);

static mut CHILD_STACK: ChildStack = ChildStack::ZERO;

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
        crate::log("integration::mmio_revoke_unmaps SKIP (no probe Mmio cap)");
        return Ok(());
    };

    for (let_go, name) in LetGo::ALL
    {
        let before = available(ctx)?;
        let held = Owned(
            cap_derive(boot_cap, syscall::RIGHTS_ALL)
                .map_err(|_| "integration::mmio_revoke_unmaps: cap_derive(held) failed")?,
        );
        check(ctx, held.0, let_go).inspect_err(|_| {
            crate::log("integration::mmio_revoke_unmaps failing way:");
            crate::log(name);
        })?;
        drop(held);
        // The next way, and the next test, start with the reaper at rest.
        crate::spawn::wait_memory_baseline(
            ctx.memory_base,
            before,
            crate::scaled_polls(MAX_POLLS),
        )?;
    }
    Ok(())
}

/// Available bytes of `memory_base`.
fn available(ctx: &TestContext) -> Result<u64, &'static str>
{
    syscall::cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "integration::mmio_revoke_unmaps: cap_info(MEMORY_AVAILABLE) failed")
}

/// One round: the grantee lets go of its capability by `let_go`, then `held` is
/// revoked. The round logs whether the reaper was still at work once the revoke
/// returned: whether `memory_base`, which holds the reaper's backlog, still had
/// less free space than just before the grantee let go, when the reaper was at
/// rest and the reader already made.
fn check(ctx: &TestContext, held: u64, let_go: LetGo) -> TestResult
{
    // On an early return the guards delete `granted`, which unmaps the page,
    // and reap a started child.
    let granted = Owned(
        cap_derive(held, syscall::RIGHTS_ALL)
            .map_err(|_| "integration::mmio_revoke_unmaps: cap_derive(granted) failed")?,
    );
    // SAFETY: `PROBE_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    // Only `reader`'s raw `read_volatile` reaches the mapping, never a
    // reference, and the test maps nothing else at PROBE_VA while the reader
    // runs (`mmio_map` § Safety).
    unsafe { mmio_map(ctx.aspace_cap, granted.0, PROBE_VA, 0) }
        .map_err(|_| "integration::mmio_revoke_unmaps: mmio_map failed")?;

    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "integration::mmio_revoke_unmaps: spawn::new_child failed")?;
    // SAFETY: `CHILD_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(CHILD_STACK)) };
    READS.store(0, Ordering::Relaxed);
    let cpus = system_info(SystemInfoType::CpuCount as u64).unwrap_or(1);
    let started = if cpus >= 2
    {
        // SAFETY: the stack is `CHILD_STACK`, this test's own `ChildStack`, on
        // which no other live thread runs (`ChildStack`'s rule).
        unsafe { crate::spawn::configure_and_start_pinned(&child, reader, stack_top, 0, 1) }
    }
    else
    {
        // SAFETY: the stack is `CHILD_STACK`, this test's own `ChildStack`, on
        // which no other live thread runs (`ChildStack`'s rule).
        unsafe { crate::spawn::configure_and_start(&child, reader, stack_top, 0) }
    };
    started.map_err(|_| "integration::mmio_revoke_unmaps: starting the reader failed")?;

    let polls = crate::scaled_polls(MAX_POLLS);
    let mut waited = 0u32;
    while READS.load(Ordering::Acquire) == 0
    {
        waited = waited.saturating_add(1);
        if waited >= polls
        {
            return Err("integration::mmio_revoke_unmaps: the reader never read the page");
        }
        syscall::thread_sleep(1).ok();
    }

    let at_rest = available(ctx)?;
    let mut left = let_go.of(ctx, granted)?;
    cap_revoke_all(held).map_err(|_| "integration::mmio_revoke_unmaps: cap_revoke failed")?;
    // The revoke freed it.
    left.take();
    crate::log_args(format_args!(
        "integration::mmio_revoke_unmaps {let_go:?} reaper_at_work={}",
        let_go != LetGo::Kept && available(ctx)? < at_rest
    ));
    if crate::page_view::is_mapped(ctx.thread_cap, PROBE_VA)?
    {
        child.delete_cspace().ok();
        child.delete_thread().ok();
        return Err("integration::mmio_revoke_unmaps: the mapping survived the revoke");
    }

    let reason = crate::spawn::wait_until_exited(child.th, polls)?;
    child.delete_thread().ok();
    child.delete_cspace().ok();
    if reason != EXIT_FAULT_BASE + crate::arch::PAGE_FAULT_LOAD_VECTOR
    {
        return Err("integration::mmio_revoke_unmaps: the reader did not die of a load fault");
    }
    Ok(())
}

/// Child entry: read the probe register until the read faults.
extern "C" fn reader(_arg: u64) -> !
{
    const REG_VA: u64 = PROBE_VA + crate::arch::MMIO_PROBE_OFFSET as u64;
    let reg = REG_VA as *const u8;
    loop
    {
        // SAFETY: PROBE_VA maps the probe page until the parent's revoke; the
        // probe register has no read side effect. After the revoke the load
        // faults and the kernel kills this thread.
        let _ = unsafe { reg.read_volatile() };
        READS.fetch_add(1, Ordering::Release);
    }
}
