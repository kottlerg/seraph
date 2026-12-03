// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/retype.rs

//! Unit tests for the retype primitive itself.
//!
//! `cap.rs` and `cap_info.rs` cover the user-visible cap-create syscalls;
//! this file exercises the lower-mechanism behaviours that aren't visible
//! from any single create call:
//!
//! - **Augment-mode** on `cap_create_aspace` / `cap_create_cspace` —
//!   topping up an existing AS/CS growth budget by passing a non-zero
//!   target. Functional coverage of the syscall path that is otherwise
//!   only reached when an explicit refill is requested, including
//!   donation counts past the wrapper's inline records (the record pages
//!   the kernel carves from the donations themselves).
//! - **PT-budget exhaustion** — repeated `mem_map` against a freshly
//!   created `AddressSpace` whose initial growth budget covers only two
//!   pool pages eventually returns `OutOfMemory` from the
//!   intermediate-PT allocation. Exercises the
//!   `pt_growth_budget_bytes`-zero failure path on both arches.
//! - **Deep PT walk** — mapping into a wide VA range forces the per-AS
//!   pool to allocate multiple intermediate PT pages. Verifies the
//!   per-arch `map_user_page_pooled` walker handles intermediate-page
//!   allocation correctly.
//! - **`CSpace` slot-page growth** — populating slots beyond the first
//!   `CSpace` slot page demonstrates `CSpace::grow` consuming pool pages.
//! - **Page-pool latency** — the teardown of a pool of ten thousand
//!   donations, and the seeding of one large donation, take interrupts
//!   between batches: a TLB shootdown of the CPU making the call is
//!   acknowledged within a bound while the call runs.
//!
//! All retype sources come from `ctx.memory_base` directly, but for the
//! page-pool latency cases, which split a piece off its top and merge it
//! back; the source cap is never deleted (the parent Memory cap is shared
//! across the suite). Each test cleans up only its own derived caps.

use ipc::IpcMessage;
use syscall::{
    cap_copy, cap_create_aspace, cap_create_cspace, cap_create_endpoint, cap_create_notification,
    cap_create_thread, cap_delete, cap_info, cap_insert, mem_map, mem_unmap, mem_unmap_reclaim,
    memory_merge, memory_split, thread_configure, thread_sleep, thread_start,
};
use syscall_abi::{
    CAP_INFO_ASPACE_PT_BUDGET, CAP_INFO_CSPACE_BUDGET, CAP_INFO_CSPACE_USED,
    CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_MEMORY_SIZE, CAP_INFO_THREAD_STATE, EXIT_KILLED,
    FAULT_LABEL, MAP_WRITABLE, RIGHTS_ALL, RIGHTS_NTF_NOTIFY, THREAD_STATE_EXITED,
};

use crate::latency::{self, Call, Measured};
use crate::{TestContext, TestResult};

const TEST_VA_BASE: u64 = 0x0000_0001_4000_0000;

use crate::cspace_geometry::{DIR_FANOUT, DIRECT_LEAVES};

/// The slot index of [`INDIRECT_SLOT`] as a `u64`, before its narrowing to `u32`.
const INDIRECT_SLOT_INDEX: u64 = (DIRECT_LEAVES + 2) * syscall_abi::CSPACE_SLOTS_PER_PAGE + 20;
const _: () = assert!(INDIRECT_SLOT_INDEX >> 32 == 0);
/// A slot past the direct region's `DIRECT_LEAVES` × `CSPACE_SLOTS_PER_PAGE`
/// slots, under the first directory page: 20 slots into the third leaf past
/// the direct region.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assert above keeps INDIRECT_SLOT_INDEX within u32"
)]
const INDIRECT_SLOT: u32 = INDIRECT_SLOT_INDEX as u32;

/// Pool pages a `CSpace` with no grown leaf spends to cover slot `index`
/// (`crate::cspace_geometry::pages_to_cover`).
fn pages_to_cover(index: u32) -> u64
{
    crate::cspace_geometry::pages_to_cover(u64::from(index))
}

/// VA of the machine-code stub inside each dedicated child address space.
/// Canonical in every paging mode (below the 2^38 Sv39 user half) and
/// distinct from other tests' VAs.
const STUB_VA: u64 = 0x3E_6000_0000;
/// Unmapped entry PC for the fault-blocked child.
const STUB_UNMAPPED_VA: u64 = 0x3E_6200_0000;
/// Badge bound with the fault handler of the fault-blocked child.
const FAULT_BADGE: u64 = 0xA5_7A5E;
/// Poll bound: ~2 s at 1 ms per poll. Applied through [`crate::scaled_polls`],
/// which stretches it past [`crate::UNSCALED_CPUS`] CPUs, where the child's
/// CPU waits for a host core.
const MAX_POLLS: u32 = 2000;

/// Exit reason of an already-`Exited` thread, or an error naming `what`.
fn exited_reason(thread: u64, what: &'static str) -> Result<u64, &'static str>
{
    let state = cap_info(thread, CAP_INFO_THREAD_STATE)
        .map_err(|_| "retype::aspace_stop: cap_info(thread state) failed")?;
    if (state >> 32) as u32 != THREAD_STATE_EXITED
    {
        return Err(what);
    }
    Ok(state & 0xFFFF_FFFF)
}

/// A frame-pool cap a test maps in place of its retyped Memory cap. The test
/// returns it with [`ScratchFrame::release`] once the address space it mapped
/// the frame into is destroyed; a failure path that returns before that
/// release leaks the frame.
struct ScratchFrame(u64);

impl ScratchFrame
{
    fn alloc() -> Result<Self, &'static str>
    {
        crate::frame_pool::alloc()
            .map(Self)
            .ok_or("retype: frame pool exhausted")
    }

    /// Return the frame to the pool.
    ///
    /// # Safety
    /// No address space may still map the frame.
    unsafe fn release(self)
    {
        // SAFETY: the cap came from frame_pool::alloc; the caller guarantees
        // nothing maps it.
        unsafe { crate::frame_pool::free(self.0) };
    }
}

/// Deleting the last capability to an `AddressSpace` stops every thread
/// bound to it with `EXIT_KILLED` (see
/// [thread-lifecycle-and-sleep.md](../../../kernel/docs/thread-lifecycle-and-sleep.md)
/// § Lifecycle State Machine). Three bound threads, each in a
/// dedicated address space and deleted from under it:
///
/// - a thread created there and never started (`Created`);
/// - a thread running a `loop {}` stub mapped into the space — on a
///   multi-CPU guest it is `current` on another CPU, with the space loaded
///   in that CPU's satp/CR3, when the delete lands;
/// - a thread parked `BlockedOnFault` on ktest's endpoint (unmapped entry
///   PC, fault handler bound, the fault message received and never
///   answered).
///
/// Everything reclaims to baseline through the thread and `CSpace` caps.
pub fn aspace_delete_stops_bound_thread(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;
    let baseline = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::aspace_stop: cap_info(baseline) failed")?;

    aspace_stop_created(memory)?;
    aspace_stop_running(ctx)?;
    aspace_stop_fault_blocked(ctx)?;

    let after = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::aspace_stop: cap_info(after) failed")?;
    if after != baseline
    {
        return Err("retype::aspace_stop: memory did not return to baseline");
    }
    Ok(())
}

/// The capabilities one phase of [`aspace_delete_stops_bound_thread`] holds,
/// and the stub frame it mapped. Dropping it deletes every cap still held
/// (a zero field holds none), the thread first, then returns the frame to the
/// pool, once the address space that mapped it is gone.
#[derive(Default)]
struct AspaceStopPhase
{
    thread: u64,
    cspace: u64,
    aspace: u64,
    ep: u64,
    stub: Option<u64>,
}

impl AspaceStopPhase
{
    /// Delete the address space, the behaviour under test, and read the
    /// bound thread's exit reason, which must be `EXIT_KILLED`; then delete
    /// the rest, reporting a failed delete. The thread not `Exited` fails with
    /// `not_exited`, another reason with `wrong_reason`.
    fn delete_aspace_and_check(
        &mut self,
        wrong_reason: &'static str,
        not_exited: &'static str,
    ) -> TestResult
    {
        let aspace = core::mem::take(&mut self.aspace);
        cap_delete(aspace).map_err(|_| "retype::aspace_stop: cap_delete(aspace) failed")?;
        let reason = exited_reason(self.thread, not_exited)?;
        for cap in [&mut self.thread, &mut self.cspace, &mut self.ep]
        {
            let held = core::mem::take(cap);
            if held != 0
            {
                cap_delete(held).map_err(|_| "retype::aspace_stop: cleanup cap_delete failed")?;
            }
        }
        if reason != EXIT_KILLED
        {
            return Err(wrong_reason);
        }
        Ok(())
    }
}

impl Drop for AspaceStopPhase
{
    fn drop(&mut self)
    {
        for cap in [self.thread, self.cspace, self.aspace, self.ep]
        {
            if cap != 0
            {
                cap_delete(cap).ok();
            }
        }
        if let Some(frame) = self.stub.take()
        {
            // SAFETY: the stub's only mapping was in `aspace`, deleted above
            // (or by the phase), and the frame came from the pool.
            unsafe { crate::frame_pool::free(frame) };
        }
    }
}

/// A thread created in the address space and never started.
fn aspace_stop_created(memory: u64) -> TestResult
{
    let mut phase = AspaceStopPhase {
        aspace: cap_create_aspace(memory, 0, 8)
            .map_err(|_| "retype::aspace_stop: cap_create_aspace failed")?,
        ..AspaceStopPhase::default()
    };
    phase.cspace = cap_create_cspace(memory, 0, 4)
        .map_err(|_| "retype::aspace_stop: cap_create_cspace failed")?;
    phase.thread = cap_create_thread(memory, phase.aspace, phase.cspace, 0, 0)
        .map_err(|_| "retype::aspace_stop: cap_create_thread failed")?;
    phase.delete_aspace_and_check(
        "retype::aspace_stop: Created thread's exit reason is not EXIT_KILLED",
        "retype::aspace_stop: Created thread not Exited after its AddressSpace was deleted",
    )
}

/// A thread running a `loop {}` stub mapped into the address space.
fn aspace_stop_running(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;
    let mut phase = AspaceStopPhase {
        aspace: cap_create_aspace(memory, 0, 8)
            .map_err(|_| "retype::aspace_stop: cap_create_aspace (spin) failed")?,
        ..AspaceStopPhase::default()
    };
    phase.cspace = cap_create_cspace(memory, 0, 4)
        .map_err(|_| "retype::aspace_stop: cap_create_cspace (spin) failed")?;
    phase.stub = Some(crate::spawn::install_stub(
        ctx,
        phase.aspace,
        STUB_VA,
        &crate::arch::code_stub::spin(),
    )?);
    phase.thread = cap_create_thread(memory, phase.aspace, phase.cspace, 0, 0)
        .map_err(|_| "retype::aspace_stop: cap_create_thread (spin) failed")?;
    // The stub never touches its stack; any VA will do.
    // SAFETY: the thread is bound to the `aspace` this test created, not
    // ktest's own, so its entry state touches nothing ktest runs on.
    unsafe { thread_configure(phase.thread, STUB_VA, STUB_VA + 0x800, 0) }
        .map_err(|_| "retype::aspace_stop: thread_configure (spin) failed")?;
    thread_start(phase.thread).map_err(|_| "retype::aspace_stop: thread_start (spin) failed")?;
    // Give the child a chance to be dispatched (on a single-CPU guest this
    // sleep is what lets it run at all).
    thread_sleep(5).ok();
    phase.delete_aspace_and_check(
        "retype::aspace_stop: running thread's exit reason is not EXIT_KILLED",
        "retype::aspace_stop: running thread not Exited after its AddressSpace was deleted",
    )
}

/// A thread parked `BlockedOnFault` on ktest's endpoint, the fault message
/// received and never answered.
fn aspace_stop_fault_blocked(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;
    let mut phase = AspaceStopPhase {
        ep: cap_create_endpoint(memory)
            .map_err(|_| "retype::aspace_stop: cap_create_endpoint failed")?,
        ..AspaceStopPhase::default()
    };
    phase.aspace = cap_create_aspace(memory, 0, 8)
        .map_err(|_| "retype::aspace_stop: cap_create_aspace (fault) failed")?;
    phase.cspace = cap_create_cspace(memory, 0, 4)
        .map_err(|_| "retype::aspace_stop: cap_create_cspace (fault) failed")?;
    phase.thread = cap_create_thread(memory, phase.aspace, phase.cspace, 0, 0)
        .map_err(|_| "retype::aspace_stop: cap_create_thread (fault) failed")?;
    crate::bind_fault_handler(phase.thread, phase.ep, FAULT_BADGE)
        .map_err(|_| "retype::aspace_stop: thread_set_fault_handler failed")?;
    // SAFETY: the thread is bound to the `aspace` this test created, not
    // ktest's own, so its entry state touches nothing ktest runs on.
    unsafe { thread_configure(phase.thread, STUB_UNMAPPED_VA, STUB_UNMAPPED_VA + 0x800, 0) }
        .map_err(|_| "retype::aspace_stop: thread_configure (fault) failed")?;
    thread_start(phase.thread).map_err(|_| "retype::aspace_stop: thread_start (fault) failed")?;
    // SAFETY: ctx.ipc_buf is the registered per-thread IPC buffer.
    let msg: IpcMessage = unsafe { ipc::ipc_recv(phase.ep, ctx.ipc_buf) }
        .map_err(|_| "retype::aspace_stop: ipc_recv(fault) failed")?;
    if msg.label != FAULT_LABEL || msg.badge != FAULT_BADGE
    {
        return Err("retype::aspace_stop: received message is not the child's fault");
    }
    // The child is now BlockedOnFault awaiting a reply that never comes.
    phase.delete_aspace_and_check(
        "retype::aspace_stop: fault-blocked thread's exit reason is not EXIT_KILLED",
        "retype::aspace_stop: fault-blocked thread not Exited after its AddressSpace was deleted",
    )
}

/// A thread deleting the last capability to its **own** `AddressSpace` is
/// stopped by that delete and never returns from it; the space is reclaimed
/// off-CPU once the thread has been scheduled away.
///
/// The child runs a stub in a dedicated address space whose only remaining
/// capability sits in the child's own `CSpace` (ktest's copy is deleted
/// before the child starts). The stub issues `SYS_CAP_DELETE` on it. ktest
/// observes the child `Exited` with `EXIT_KILLED`, then reclaims the thread
/// and `CSpace` and waits for memory to return to baseline — the address
/// space's own reclaim completes on the child's CPU after it is off it.
pub fn aspace_self_delete_stops_caller(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;
    let baseline = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::aspace_self_delete: cap_info(baseline) failed")?;
    let aspace = cap_create_aspace(memory, 0, 8)
        .map_err(|_| "retype::aspace_self_delete: cap_create_aspace failed")?;
    let cspace = cap_create_cspace(memory, 0, 4)
        .map_err(|_| "retype::aspace_self_delete: cap_create_cspace failed")?;
    let child_as = cap_copy(aspace, cspace, RIGHTS_ALL)
        .map_err(|_| "retype::aspace_self_delete: cap_copy(aspace) failed")?;
    let frame = crate::spawn::install_stub(
        ctx,
        aspace,
        STUB_VA,
        &crate::arch::code_stub::self_delete(child_as),
    )?;
    let thread = cap_create_thread(memory, aspace, cspace, 0, 0)
        .map_err(|_| "retype::aspace_self_delete: cap_create_thread failed")?;
    // SAFETY: the thread is bound to the `aspace` this test created, not
    // ktest's own, so its entry state touches nothing ktest runs on.
    unsafe { thread_configure(thread, STUB_VA, STUB_VA + 0x800, 0) }
        .map_err(|_| "retype::aspace_self_delete: thread_configure failed")?;
    // Drop ktest's capability first, so the child's delete is the last one.
    cap_delete(aspace).map_err(|_| "retype::aspace_self_delete: cap_delete(aspace) failed")?;
    thread_start(thread).map_err(|_| "retype::aspace_self_delete: thread_start failed")?;

    let reason = crate::spawn::wait_until_exited(thread, crate::scaled_polls(MAX_POLLS));
    cap_delete(thread).map_err(|_| "retype::aspace_self_delete: cap_delete(thread) failed")?;
    cap_delete(cspace).map_err(|_| "retype::aspace_self_delete: cap_delete(cspace) failed")?;
    // SAFETY: the only mapping of `frame` went with the address space.
    unsafe { crate::frame_pool::free(frame) };
    if reason? != EXIT_KILLED
    {
        return Err("retype::aspace_self_delete: child's exit reason is not EXIT_KILLED");
    }
    crate::spawn::wait_memory_baseline(memory, baseline, crate::scaled_polls(MAX_POLLS))
        .map_err(|_| "retype::aspace_self_delete: memory did not return to baseline")
}

const SYS_OUT_OF_MEMORY: i64 = syscall_abi::SyscallError::OutOfMemory as i64;

/// Augment-mode on `cap_create_aspace` increases the target AS's PT
/// growth budget without creating a new AS.
pub fn aspace_augment_grows_budget(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;

    // Create an AS with the minimum useful slab: page 0 = wrapper page,
    // page 1 = root PT, no pool pages.
    let aspace = cap_create_aspace(memory, 0, 2)
        .map_err(|_| "retype::aspace_augment: cap_create_aspace failed")?;
    let initial_budget = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
        .map_err(|_| "retype::aspace_augment: cap_info(initial budget) failed")?;

    // Augment by 4 pages.
    if cap_create_aspace(memory, aspace, 4).is_err()
    {
        cap_delete(aspace).ok();
        return Err("retype::aspace_augment: augment cap_create_aspace failed");
    }
    let augmented_budget = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
        .map_err(|_| "retype::aspace_augment: cap_info(augmented budget) failed")?;

    cap_delete(aspace).ok();

    if augmented_budget <= initial_budget
    {
        return Err("retype::aspace_augment: budget did not grow");
    }
    Ok(())
}

/// Augment-mode on `cap_create_cspace` increases the target CS's slot-
/// page growth budget without creating a new CS.
pub fn cspace_augment_grows_budget(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;

    let cspace = cap_create_cspace(memory, 0, 1)
        .map_err(|_| "retype::cspace_augment: cap_create_cspace failed")?;
    let initial_budget = cap_info(cspace, CAP_INFO_CSPACE_BUDGET)
        .map_err(|_| "retype::cspace_augment: cap_info(initial budget) failed")?;

    if cap_create_cspace(memory, cspace, 2).is_err()
    {
        cap_delete(cspace).ok();
        return Err("retype::cspace_augment: augment cap_create_cspace failed");
    }
    let augmented_budget = cap_info(cspace, CAP_INFO_CSPACE_BUDGET)
        .map_err(|_| "retype::cspace_augment: cap_info(augmented budget) failed")?;

    cap_delete(cspace).ok();

    if augmented_budget <= initial_budget
    {
        return Err("retype::cspace_augment: budget did not grow");
    }
    Ok(())
}

/// `mem_map` against a freshly minted AS whose budget is small must
/// return `OutOfMemory` once the pool is drained. Maps page-after-page
/// across a VA range wide enough to force intermediate PT page
/// allocation.
pub fn pt_budget_exhaustion_returns_oom(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;
    // The mapped pages come from a frame-pool cap: `mem_map` refuses the
    // region of `memory` that the retypes below consume.
    let scratch = ScratchFrame::alloc()?;
    let frame = scratch.0;

    // Slab layout: page 0 = wrapper, page 1 = root PT, pages 2..4 = 2
    // pool pages — enough to allocate a few intermediate PT pages but
    // not unbounded. The map loop below is sized to exhaust this.
    let aspace = cap_create_aspace(memory, 0, 4)
        .map_err(|_| "retype::pt_budget: cap_create_aspace failed")?;

    // Map further pages spaced by 1 GiB so each new mapping forces a
    // fresh intermediate PT page (a distinct level-2 slot on x86-64 and in
    // every riscv64 paging mode). After ≤ 3 mappings the pool is exhausted.
    let mut got_oom = false;
    for i in 0..16u64
    {
        // 1 GiB stride
        let Some(va) = region_va(i, 0x4000_0000)
        else
        {
            cap_delete(aspace).ok();
            return Err("retype::pt_budget: region address out of range");
        };
        // SAFETY: `aspace` is a fresh AddressSpace no ktest code runs in, so a
        // mapping at `va` there (past the scratch band once the stride leaves
        // it) holds no Rust object or IPC page of ktest.
        match unsafe { mem_map(frame, aspace, va, 0, 1, MAP_WRITABLE) }
        {
            Ok(()) =>
            {}
            Err(SYS_OUT_OF_MEMORY) =>
            {
                got_oom = true;
                break;
            }
            Err(_) => break,
        }
    }

    cap_delete(aspace).ok();
    // SAFETY: the address space the frame was mapped into is destroyed.
    unsafe { scratch.release() };

    if !got_oom
    {
        return Err("retype::pt_budget: exhaustion did not return OutOfMemory");
    }
    Ok(())
}

/// Mapping into a wide VA range forces multiple distinct intermediate-PT
/// pages to be allocated from the per-AS pool. With a generously sized
/// pool, every map must succeed.
pub fn deep_pt_walk_consumes_pool(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;
    // The mapped pages come from a frame-pool cap: `mem_map` refuses the
    // region of `memory` that the retypes below consume.
    let scratch = ScratchFrame::alloc()?;
    let frame = scratch.0;

    // A 32-page slab (30 pool pages after the wrapper and root PT) covers
    // ≥ 4 mappings spread across distinct intermediate PT regions (each fresh
    // region needs 2-4 intermediate PT pages depending on arch, paging mode,
    // and sharing).
    let aspace = cap_create_aspace(memory, 0, 32)
        .map_err(|_| "retype::deep_pt: cap_create_aspace failed")?;

    let mappings = 4usize;
    let stride: u64 = 0x4000_0000; // 1 GiB stride forces fresh level-2 entries.
    for i in 0..mappings
    {
        let Some(va) = region_va(i as u64, stride)
        else
        {
            cap_delete(aspace).ok();
            return Err("retype::deep_pt: region address out of range");
        };
        // SAFETY: `aspace` is a fresh AddressSpace no ktest code runs in, so a
        // mapping change at `va` there (past the scratch band once the stride
        // leaves it) touches no Rust object or IPC page of ktest.
        if unsafe { mem_map(frame, aspace, va, 0, 1, MAP_WRITABLE) }.is_err()
        {
            cap_delete(aspace).ok();
            return Err("retype::deep_pt: mem_map failed despite ample budget");
        }
    }

    // Unmap each page so the AS is clean before deletion.
    for i in 0..mappings
    {
        let Some(va) = region_va(i as u64, stride)
        else
        {
            cap_delete(aspace).ok();
            return Err("retype::deep_pt: region address out of range");
        };
        // SAFETY: `aspace` is a fresh AddressSpace no ktest code runs in, so a
        // mapping change at `va` there (past the scratch band once the stride
        // leaves it) touches no Rust object or IPC page of ktest.
        unsafe { mem_unmap(aspace, va, 1) }.ok();
    }

    cap_delete(aspace).ok();
    // SAFETY: the address space the frame was mapped into is destroyed.
    unsafe { scratch.release() };
    Ok(())
}

/// `mem_unmap_reclaim` (the `MEM_UNMAP_RECLAIM_PTS` path) returns the
/// intermediate page tables a freed span empties back to the per-AS pool,
/// crediting `pt_growth_budget_bytes`. A fresh single-page mapping at a clean
/// VA allocates one intermediate table per non-root level (three on x86-64;
/// two to four on riscv64 depending on the negotiated paging mode); tearing
/// the region down reclaims them all (the budget round-trips to its pre-map
/// value), and the same VA then remaps from the returned pool pages.
pub fn region_unmap_reclaims_pt_budget(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;
    // The mapped pages come from a frame-pool cap: `mem_map` refuses the
    // region of `memory` that the retypes below consume.
    let scratch = ScratchFrame::alloc()?;
    let frame = scratch.0;

    // Slab: page 0 = wrapper, page 1 = root PT, pages 2..8 = 6 pool pages —
    // ample for the two to four intermediate tables a single fresh mapping needs.
    let aspace = cap_create_aspace(memory, 0, 8)
        .map_err(|_| "retype::region_reclaim: cap_create_aspace failed")?;

    let budget0 = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
        .map_err(|_| "retype::region_reclaim: cap_info(budget0) failed")?;

    // Map one page at a fresh 2 MiB-aligned VA: allocates the full intermediate
    // chain (one table per non-root level) from the pool.
    // SAFETY: `TEST_VA_BASE` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    if unsafe { mem_map(frame, aspace, TEST_VA_BASE, 0, 1, MAP_WRITABLE) }.is_err()
    {
        cap_delete(aspace).ok();
        return Err("retype::region_reclaim: initial mem_map failed");
    }
    let budget1 = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
        .map_err(|_| "retype::region_reclaim: cap_info(budget1) failed")?;
    if budget1 >= budget0
    {
        cap_delete(aspace).ok();
        return Err("retype::region_reclaim: mapping did not consume PT budget");
    }

    // Reclaiming unmap: clears the leaf, empties every intermediate table on the
    // chain, returns them all to the pool and credits the budget.
    // SAFETY: `TEST_VA_BASE` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    if unsafe { mem_unmap_reclaim(aspace, TEST_VA_BASE, 1) }.is_err()
    {
        cap_delete(aspace).ok();
        return Err("retype::region_reclaim: mem_unmap_reclaim failed");
    }
    let budget2 = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
        .map_err(|_| "retype::region_reclaim: cap_info(budget2) failed")?;
    if budget2 <= budget1
    {
        cap_delete(aspace).ok();
        return Err("retype::region_reclaim: unmap did not credit PT budget");
    }
    if budget2 != budget0
    {
        cap_delete(aspace).ok();
        return Err("retype::region_reclaim: reclaimed budget != pre-map budget");
    }

    // The returned pages are reusable: remap the same VA (re-allocates the
    // chain from the pool), then tear it down again.
    // SAFETY: `TEST_VA_BASE` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    if unsafe { mem_map(frame, aspace, TEST_VA_BASE, 0, 1, MAP_WRITABLE) }.is_err()
    {
        cap_delete(aspace).ok();
        return Err("retype::region_reclaim: remap after reclaim failed");
    }
    // SAFETY: `TEST_VA_BASE` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_unmap_reclaim(aspace, TEST_VA_BASE, 1) }.ok();

    cap_delete(aspace).ok();
    // SAFETY: the address space the frame was mapped into is destroyed.
    unsafe { scratch.release() };
    Ok(())
}

/// A burst of concurrent distinct-VA regions holds peak PT-pool RAM while all
/// are mapped; reclaiming-unmap of each returns its intermediate tables, so the
/// budget recovers to its pre-burst value instead of staying depressed until
/// address-space death. This is the #273 peak-concurrency retention case: the
/// 1 GiB stride gives every region its own tables below the level-2 slot, under
/// whatever upper-level tables the paging mode shares, and the final unmap empties
/// and frees those shared tables too — a full round-trip to baseline.
pub fn concurrent_regions_release_pt_budget_on_unmap(ctx: &TestContext) -> TestResult
{
    const N: u64 = 6;
    const STRIDE: u64 = 0x4000_0000; // 1 GiB — distinct level-2 slot per region.

    let memory = ctx.memory_base;
    // The mapped pages come from a frame-pool cap: `mem_map` refuses the
    // region of `memory` that the retypes below consume.
    let scratch = ScratchFrame::alloc()?;
    let frame = scratch.0;

    // Generous pool: N regions' per-region intermediate tables plus any shared
    // upper-level tables, with slack.
    let aspace = cap_create_aspace(memory, 0, 64)
        .map_err(|_| "retype::concurrent_regions: cap_create_aspace failed")?;

    let baseline = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
        .map_err(|_| "retype::concurrent_regions: cap_info(baseline) failed")?;

    // Map the whole burst (peak concurrency): budget drops as PTs allocate.
    for i in 0..N
    {
        let Some(va) = region_va(i, STRIDE)
        else
        {
            cap_delete(aspace).ok();
            return Err("retype::concurrent_regions: region address out of range");
        };
        // SAFETY: `aspace` is a fresh AddressSpace no ktest code runs in, so a
        // mapping change at `va` there (past the scratch band once the stride
        // leaves it) touches no Rust object or IPC page of ktest.
        if unsafe { mem_map(frame, aspace, va, 0, 1, MAP_WRITABLE) }.is_err()
        {
            cap_delete(aspace).ok();
            return Err("retype::concurrent_regions: mem_map failed");
        }
    }
    let peak = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
        .map_err(|_| "retype::concurrent_regions: cap_info(peak) failed")?;
    if peak >= baseline
    {
        cap_delete(aspace).ok();
        return Err("retype::concurrent_regions: burst did not consume PT budget");
    }

    // Reclaiming-unmap each region; the budget must climb back to baseline.
    for i in 0..N
    {
        let Some(va) = region_va(i, STRIDE)
        else
        {
            cap_delete(aspace).ok();
            return Err("retype::concurrent_regions: region address out of range");
        };
        // SAFETY: `aspace` is a fresh AddressSpace no ktest code runs in, so a
        // mapping change at `va` there (past the scratch band once the stride
        // leaves it) touches no Rust object or IPC page of ktest.
        if unsafe { mem_unmap_reclaim(aspace, va, 1) }.is_err()
        {
            cap_delete(aspace).ok();
            return Err("retype::concurrent_regions: mem_unmap_reclaim failed");
        }
    }
    let after = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
        .map_err(|_| "retype::concurrent_regions: cap_info(after) failed")?;

    cap_delete(aspace).ok();
    // SAFETY: the address space the frame was mapped into is destroyed.
    unsafe { scratch.release() };

    if after != baseline
    {
        return Err("retype::concurrent_regions: PT budget not fully released on unmap");
    }
    Ok(())
}

/// `CSpace::grow` consumes pool pages as slots are inserted past the
/// first slot page's capacity. `CAP_INFO_CSPACE_USED` advances and
/// `CAP_INFO_CSPACE_BUDGET` drops in step.
pub fn cspace_grow_consumes_pool(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;

    // init_pages = 3 → wrapper page + 2 pool pages: two leaves of
    // `CSPACE_SLOTS_PER_PAGE` slots, less reserved slot 0.
    let cspace = cap_create_cspace(memory, 0, 3)
        .map_err(|_| "retype::cspace_grow: cap_create_cspace failed")?;
    let Ok(used_before) = cap_info(cspace, CAP_INFO_CSPACE_USED)
    else
    {
        cap_delete(cspace).ok();
        return Err("retype::cspace_grow: cap_info(used before) failed");
    };
    let Ok(budget_before) = cap_info(cspace, CAP_INFO_CSPACE_BUDGET)
    else
    {
        cap_delete(cspace).ok();
        return Err("retype::cspace_grow: cap_info(budget before) failed");
    };

    let Ok(probe) = cap_create_endpoint(memory)
    else
    {
        cap_delete(cspace).ok();
        return Err("retype::cspace_grow: cap_create_endpoint failed");
    };

    // Copy a quarter page past the first slot page's
    // `CSPACE_SLOTS_PER_PAGE` slots (the kernel's `L2_SIZE`), forcing at
    // least one grow.
    let copies = syscall_abi::CSPACE_SLOTS_PER_PAGE + syscall_abi::CSPACE_SLOTS_PER_PAGE / 4;
    for _ in 0..copies
    {
        match cap_copy(probe, cspace, 1)
        {
            Ok(_) =>
            {}
            Err(SYS_OUT_OF_MEMORY) => break,
            Err(_) =>
            {
                cap_delete(probe).ok();
                cap_delete(cspace).ok();
                return Err(
                    "retype::cspace_grow: cap_copy failed for a reason other than the pool",
                );
            }
        }
    }

    let used_after = cap_info(cspace, CAP_INFO_CSPACE_USED);
    let budget_after = cap_info(cspace, CAP_INFO_CSPACE_BUDGET);

    cap_delete(probe).ok();
    cap_delete(cspace).ok();

    let used_after = used_after.map_err(|_| "retype::cspace_grow: cap_info(used after) failed")?;
    let budget_after =
        budget_after.map_err(|_| "retype::cspace_grow: cap_info(budget after) failed")?;

    if used_after <= used_before
    {
        return Err("retype::cspace_grow: slots_used did not advance");
    }
    if budget_after >= budget_before
    {
        return Err("retype::cspace_grow: budget did not decrease as pool was consumed");
    }
    Ok(())
}

/// Pool exhaustion is refillable: an exhausted slot-page pool fails the
/// insert with `OutOfMemory` (-8) once only the IPC receive reserve
/// (`CSPACE_IPC_RECV_RESERVE` slots) is free, and an augment-mode donation
/// lifts the bound — every donated page's worth of inserts then succeeds.
/// Capacity is whatever the paid pool backs; no quota error exists below
/// the directory's structural ceiling.
pub fn cspace_pool_exhaust_then_augment(ctx: &TestContext) -> TestResult
{
    // Slots one pool page backs (the kernel's `L2_SIZE`).
    const PAGE_SLOTS: u64 = syscall_abi::CSPACE_SLOTS_PER_PAGE;

    let memory = ctx.memory_base;

    // init_pages = 2 → 1 pool page → PAGE_SLOTS - 1 usable slots (slot 0 is
    // the null slot).
    let cspace = cap_create_cspace(memory, 0, 2)
        .map_err(|_| "retype::pool_exhaust: cap_create_cspace failed")?;
    let Ok(probe) = cap_create_endpoint(memory)
    else
    {
        cap_delete(cspace).ok();
        return Err("retype::pool_exhaust: cap_create_endpoint failed");
    };

    // Copy until the first failure: the seeded pool backs PAGE_SLOTS - 1
    // slots, of which the IPC receive reserve keeps CSPACE_IPC_RECV_RESERVE
    // free, so that many fewer copies succeed before pool exhaustion.
    let mut ok_before = 0u64;
    let mut err_at_pool = 0i64;
    for _ in 0..PAGE_SLOTS
    {
        match cap_copy(probe, cspace, 1)
        {
            Ok(_) => ok_before = ok_before.saturating_add(1),
            Err(e) =>
            {
                err_at_pool = e;
                break;
            }
        }
    }

    // Refill the pool (2 more slot pages); every backed slot must then accept
    // an insert with no error in between.
    let augment_ok = cap_create_cspace(memory, cspace, 2).is_ok();
    let mut ok_after = 0u64;
    let mut err_after = 0i64;
    for _ in 0..=2 * PAGE_SLOTS
    {
        match cap_copy(probe, cspace, 1)
        {
            Ok(_) => ok_after = ok_after.saturating_add(1),
            Err(e) =>
            {
                err_after = e;
                break;
            }
        }
    }

    // Deleting the CSpace cap reclaims the copies wholesale.
    cap_delete(probe).ok();
    cap_delete(cspace).ok();

    if ok_before != PAGE_SLOTS - 1 - syscall_abi::CSPACE_IPC_RECV_RESERVE
        || err_at_pool != SYS_OUT_OF_MEMORY
    {
        return Err(
            "retype::pool_exhaust: pool exhaustion did not surface OutOfMemory at the reserve",
        );
    }
    if !augment_ok
    {
        return Err("retype::pool_exhaust: augment-mode refill failed");
    }
    if ok_after != 2 * PAGE_SLOTS || err_after != SYS_OUT_OF_MEMORY
    {
        return Err(
            "retype::pool_exhaust: augmented pool did not back exactly two pages of inserts",
        );
    }
    Ok(())
}

/// The indirect directory region works end to end: explicit-destination
/// placement past the direct region (`INDIRECT_SLOT`) and — memory
/// permitting — at index 1,000,000, growing every intermediate leaf and the
/// covering pool-paid directory pages. The wholesale delete reclaims the
/// entire slab.
pub fn cspace_indirect_region(ctx: &TestContext) -> TestResult
{
    const PAGE: u64 = syscall_abi::PAGE_SIZE;
    const DEEP_SLOT: u32 = 1_000_000;
    let deep_pool_pages = pages_to_cover(DEEP_SLOT);
    // INDIRECT_SLOT one leaf on: slots per leaf page are the kernel's
    // `L2_SIZE`, published in the ABI. Taken before any capability exists,
    // so the refusal needs no cleanup.
    let next_leaf_slot = u32::try_from(syscall_abi::CSPACE_SLOTS_PER_PAGE)
        .ok()
        .and_then(|leaf| INDIRECT_SLOT.checked_add(leaf))
        .ok_or("retype::indirect: CSPACE_SLOTS_PER_PAGE exceeds a slot index")?;

    let memory = ctx.memory_base;
    let baseline = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::indirect: cap_info(baseline) failed")?;
    let probe = cap_create_notification(memory)
        .map_err(|_| "retype::indirect: cap_create_notification failed")?;

    let Ok(cspace) = cap_create_cspace(memory, 0, 4)
    else
    {
        cap_delete(probe).ok();
        return Err("retype::indirect: cap_create_cspace failed");
    };

    // Deep placement first (while the pool is coldest): fund it only if the
    // source cap has comfortable headroom, otherwise skip-pass the deep
    // half — CI guests with small RAM still exercise the small crossing.
    let deep_need = deep_pool_pages
        .checked_add(4096)
        .and_then(|pages| pages.checked_mul(PAGE))
        .ok_or("retype::indirect: deep pool size out of range")?;
    let deep = baseline > deep_need;
    if deep
    {
        if cap_create_cspace(memory, cspace, deep_pool_pages).is_err()
        {
            cap_delete(cspace).ok();
            cap_delete(probe).ok();
            return Err("retype::indirect: deep augment failed");
        }
        if cap_insert(probe, cspace, DEEP_SLOT, RIGHTS_NTF_NOTIFY).is_err()
        {
            cap_delete(cspace).ok();
            cap_delete(probe).ok();
            return Err("retype::indirect: cap_insert(DEEP_SLOT) failed");
        }
    }
    else
    {
        crate::log("ktest: retype::cspace_indirect_region deep half SKIP (low memory)");
        // Small augment instead: enough pool to cover INDIRECT_SLOT.
        if cap_create_cspace(memory, cspace, pages_to_cover(INDIRECT_SLOT)).is_err()
        {
            cap_delete(cspace).ok();
            cap_delete(probe).ok();
            return Err("retype::indirect: small augment failed");
        }
    }

    // Small crossing: the first indirect leaves, three-level lookup path.
    if cap_insert(probe, cspace, INDIRECT_SLOT, RIGHTS_NTF_NOTIFY).is_err()
    {
        cap_delete(cspace).ok();
        cap_delete(probe).ok();
        return Err("retype::indirect: cap_insert(INDIRECT_SLOT) failed");
    }

    // Explicit high-slot MOVE: same growth contract on the path that also
    // holds the derivation lock. The moved cap is consumed from this
    // CSpace and lands in the target.
    let Ok(mover) = cap_create_notification(memory)
    else
    {
        cap_delete(cspace).ok();
        cap_delete(probe).ok();
        return Err("retype::indirect: cap_create_notification(mover) failed");
    };
    if syscall::cap_move(mover, cspace, next_leaf_slot).is_err()
    {
        cap_delete(mover).ok();
        cap_delete(cspace).ok();
        cap_delete(probe).ok();
        return Err("retype::indirect: cap_move to a high explicit slot failed");
    }

    let Ok(used) = cap_info(cspace, CAP_INFO_CSPACE_USED)
    else
    {
        cap_delete(cspace).ok();
        cap_delete(probe).ok();
        return Err("retype::indirect: cap_info(used) failed");
    };
    let expected_used = if deep { 3 } else { 2 };
    // An occupied high slot must also reject a second explicit placement.
    let occupied = cap_insert(probe, cspace, INDIRECT_SLOT, RIGHTS_NTF_NOTIFY).is_err();

    // Wholesale reclaim.
    let cspace_deleted = cap_delete(cspace);
    let probe_deleted = cap_delete(probe);
    cspace_deleted.map_err(|_| "retype::indirect: cap_delete(cspace) failed")?;
    probe_deleted.map_err(|_| "retype::indirect: cap_delete(probe) failed")?;

    if used != expected_used
    {
        return Err("retype::indirect: CSPACE_USED mismatch after explicit placements");
    }
    if !occupied
    {
        return Err("retype::indirect: re-placement at an occupied high slot succeeded");
    }
    let after = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::indirect: cap_info(after) failed")?;
    if after != baseline
    {
        return Err("retype::indirect: slab not fully reclaimed on delete");
    }
    Ok(())
}

/// The double-indirect region works end to end, memory permitting: an
/// explicit placement at slot 4,000,000, past 3,677,184 slots and past the
/// region's first level-1 directory page, grows every leaf below it and the
/// directory pages above them at every level, spending
/// exactly `pages_to_cover` pages of a pool funded with that many; a second
/// placement there is refused as occupied; and the wholesale delete returns
/// the source Memory to its baseline. A source cap without the headroom
/// (about 280 MiB) skip-passes.
pub fn cspace_double_indirect_region(ctx: &TestContext) -> TestResult
{
    const PAGE: u64 = syscall_abi::PAGE_SIZE;
    const DEEP_SLOT: u32 = 4_000_000;
    const _: () = assert!(
        DEEP_SLOT as u64 / syscall_abi::CSPACE_SLOTS_PER_PAGE
            >= crate::cspace_geometry::DOUBLE_BASE + crate::cspace_geometry::DIR_FANOUT
    );
    const _: () = assert!(
        (DEEP_SLOT as u64)
            < crate::cspace_geometry::TRIPLE_BASE * syscall_abi::CSPACE_SLOTS_PER_PAGE
    );
    let pool_pages = pages_to_cover(DEEP_SLOT);

    let memory = ctx.memory_base;
    let baseline = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::double: cap_info(baseline) failed")?;
    let need = pool_pages
        .checked_add(4096)
        .and_then(|pages| pages.checked_mul(PAGE))
        .ok_or("retype::double: pool size out of range")?;
    if baseline <= need
    {
        crate::log("ktest: retype::cspace_double_indirect_region SKIP (low memory)");
        return Ok(());
    }
    let probe = cap_create_notification(memory)
        .map_err(|_| "retype::double: cap_create_notification failed")?;
    // init_pages = 1: the wrapper alone, so the pool is exactly the donation.
    let Ok(cspace) = cap_create_cspace(memory, 0, 1)
    else
    {
        cap_delete(probe).ok();
        return Err("retype::double: cap_create_cspace failed");
    };
    let placed = cap_create_cspace(memory, cspace, pool_pages)
        .map_err(|_| "retype::double: augment failed")
        .and_then(|_| {
            cap_insert(probe, cspace, DEEP_SLOT, RIGHTS_NTF_NOTIFY)
                .map_err(|_| "retype::double: cap_insert(DEEP_SLOT) failed")
        });
    let used = cap_info(cspace, CAP_INFO_CSPACE_USED);
    let budget = cap_info(cspace, CAP_INFO_CSPACE_BUDGET);
    let occupied = cap_insert(probe, cspace, DEEP_SLOT, RIGHTS_NTF_NOTIFY).is_err();

    let cspace_deleted = cap_delete(cspace);
    let probe_deleted = cap_delete(probe);
    placed?;
    cspace_deleted.map_err(|_| "retype::double: cap_delete(cspace) failed")?;
    probe_deleted.map_err(|_| "retype::double: cap_delete(probe) failed")?;
    if used != Ok(1)
    {
        return Err("retype::double: CSPACE_USED is not the one placement");
    }
    if budget != Ok(0)
    {
        return Err("retype::double: the placement did not spend exactly pages_to_cover pages");
    }
    if !occupied
    {
        return Err("retype::double: re-placement at an occupied deep slot succeeded");
    }
    let after = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::double: cap_info(after) failed")?;
    if after != baseline
    {
        return Err("retype::double: slab not fully reclaimed on delete");
    }
    Ok(())
}

/// A doomed explicit placement fails fast without consuming any pool
/// page: covering `INDIRECT_SLOT` needs `pages_to_cover(INDIRECT_SLOT)` pages
/// (every leaf through its own plus the first directory page) against a
/// 1-page pool, and the budget is untouched after the rejection.
pub fn cspace_explicit_placement_fast_fail(ctx: &TestContext) -> TestResult
{
    const PAGE: u64 = syscall_abi::PAGE_SIZE;
    let memory = ctx.memory_base;
    let cspace = cap_create_cspace(memory, 0, 2)
        .map_err(|_| "retype::fast_fail: cap_create_cspace failed")?;
    let Ok(probe) = cap_create_endpoint(memory)
    else
    {
        cap_delete(cspace).ok();
        return Err("retype::fast_fail: cap_create_endpoint failed");
    };

    let before = cap_info(cspace, CAP_INFO_CSPACE_BUDGET);
    let doomed = cap_insert(probe, cspace, INDIRECT_SLOT, syscall::RIGHTS_ALL);
    let after = cap_info(cspace, CAP_INFO_CSPACE_BUDGET);
    cap_delete(probe).ok();
    cap_delete(cspace).ok();
    let before = before.map_err(|_| "retype::fast_fail: cap_info(budget) failed")?;
    let after = after.map_err(|_| "retype::fast_fail: cap_info(budget after) failed")?;
    if doomed != Err(SYS_OUT_OF_MEMORY) || before != after || before != PAGE
    {
        return Err("retype::fast_fail: doomed placement consumed budget");
    }
    Ok(())
}

/// A directory page that outlives a failed leaf allocation stays
/// published and is not re-charged: with exactly one pool page at the
/// direct/indirect boundary, the auto-allocating grow spends it on the
/// directory page and fails the leaf with `OutOfMemory`; after a one-page
/// refill the next insert succeeds without buying the directory page
/// again.
pub fn cspace_dir_page_survives_failed_grow(ctx: &TestContext) -> TestResult
{
    // The direct leaves of `CSPACE_SLOTS_PER_PAGE` slots (the kernel's
    // `L2_SIZE`), minus reserved slot 0.
    const DIRECT_SLOTS: u64 = DIRECT_LEAVES * syscall_abi::CSPACE_SLOTS_PER_PAGE - 1;

    let memory = ctx.memory_base;
    let cspace = cap_create_cspace(memory, 0, 2)
        .map_err(|_| "retype::dir_survives: cap_create_cspace failed")?;
    let Ok(probe) = cap_create_endpoint(memory)
    else
    {
        cap_delete(cspace).ok();
        return Err("retype::dir_survives: cap_create_endpoint failed");
    };

    // Fill the whole direct region, all but the IPC receive reserve, so
    // general allocations stop exactly at the direct/indirect boundary: the
    // direct leaves less the one seeded.
    if cap_create_cspace(memory, cspace, DIRECT_LEAVES - 1).is_err()
    {
        cap_delete(probe).ok();
        cap_delete(cspace).ok();
        return Err("retype::dir_survives: boundary augment failed");
    }
    for _ in 0..DIRECT_SLOTS - syscall_abi::CSPACE_IPC_RECV_RESERVE
    {
        if cap_copy(probe, cspace, 1).is_err()
        {
            cap_delete(probe).ok();
            cap_delete(cspace).ok();
            return Err("retype::dir_survives: direct-region fill failed early");
        }
    }

    // One page in the pool at the boundary: the grow buys the directory
    // page, then fails the leaf.
    if cap_create_cspace(memory, cspace, 1).is_err()
    {
        cap_delete(probe).ok();
        cap_delete(cspace).ok();
        return Err("retype::dir_survives: one-page refill failed");
    }
    let at_boundary = cap_copy(probe, cspace, 1);
    let Ok(budget_after_fail) = cap_info(cspace, CAP_INFO_CSPACE_BUDGET)
    else
    {
        cap_delete(probe).ok();
        cap_delete(cspace).ok();
        return Err("retype::dir_survives: cap_info(budget after boundary) failed");
    };
    if at_boundary != Err(SYS_OUT_OF_MEMORY) || budget_after_fail != 0
    {
        cap_delete(probe).ok();
        cap_delete(cspace).ok();
        return Err("retype::dir_survives: boundary grow did not fail after buying the dir page");
    }

    // One more page: the surviving directory page is not re-charged, so a
    // single page now buys the first indirect leaf. Its
    // `CSPACE_SLOTS_PER_PAGE` slots join the `CSPACE_IPC_RECV_RESERVE` slots
    // the reserve kept free, so exactly that many more general inserts
    // succeed before the reserve is reached again.
    if cap_create_cspace(memory, cspace, 1).is_err()
    {
        cap_delete(probe).ok();
        cap_delete(cspace).ok();
        return Err("retype::dir_survives: second refill failed");
    }
    let mut landed = 0u64;
    for _ in 0..=syscall_abi::CSPACE_SLOTS_PER_PAGE
    {
        if cap_copy(probe, cspace, 1).is_err()
        {
            break;
        }
        landed = landed.saturating_add(1);
    }
    cap_delete(probe).ok();
    cap_delete(cspace).ok();
    match landed
    {
        syscall_abi::CSPACE_SLOTS_PER_PAGE => Ok(()),
        0 => Err("retype::dir_survives: insert after refill failed — dir page re-charged?"),
        _ => Err("retype::dir_survives: the refill page did not back exactly one leaf"),
    }
}

/// Donations are unbounded in count: past the wrapper's inline records they
/// spill into record pages carved from the donations themselves (see
/// [capability-internals.md](../../../kernel/docs/capability-internals.md)
/// § Donation Records). Two hundred
/// donations of one page each cross the inline limit and one full record page,
/// so exactly two donations supply a record page and seed nothing; every
/// other page is usable, and the wholesale delete returns all of them to
/// the source Memory cap.
pub fn cspace_augment_many(ctx: &TestContext) -> TestResult
{
    const PAGE: u64 = syscall_abi::PAGE_SIZE;
    const DONATIONS: u64 = 200;
    // Donations 16 and 143 open the two record pages: the inline records
    // hold the create-time slab plus fifteen donations, and a record page
    // holds 127 records — the kernel's RECORDS_PER_PAGE: a page's 4096
    // bytes less a 16-byte header, over 32-byte records — the first being its
    // own donation.
    const RECORD_PAGES: u64 = 2;
    const SEEDED: u64 = DONATIONS - RECORD_PAGES;
    // Directory pages the pool pays for leaves past the direct region; each
    // costs a page that would otherwise be a leaf. For the 198 seeded pages
    // here: one directory page, leaving 197 leaves.
    const fn directory_pages(pool_pages: u64) -> u64
    {
        let mut dirs = 0;
        while pool_pages
            .saturating_sub(dirs)
            .saturating_sub(DIRECT_LEAVES)
            > dirs.saturating_mul(DIR_FANOUT)
        {
            dirs = dirs.saturating_add(1);
        }
        dirs
    }
    const DIRECTORY_PAGES: u64 = directory_pages(SEEDED);
    // Slots per leaf page: the kernel's `L2_SIZE`, published in the ABI.
    const SLOTS_PER_LEAF: u64 = syscall_abi::CSPACE_SLOTS_PER_PAGE;
    let memory = ctx.memory_base;

    let baseline = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::cspace_augment_many: cap_info(baseline) failed")?;

    // init_pages = 1 → wrapper only: empty pool, zero budget.
    let cspace = cap_create_cspace(memory, 0, 1)
        .map_err(|_| "retype::cspace_augment_many: cap_create_cspace failed")?;
    let mut augment_failures = 0u32;
    for _ in 0..DONATIONS
    {
        if cap_create_cspace(memory, cspace, 1).is_err()
        {
            augment_failures = augment_failures.saturating_add(1);
        }
    }
    let Ok(budget) = cap_info(cspace, CAP_INFO_CSPACE_BUDGET)
    else
    {
        cap_delete(cspace).ok();
        return Err("retype::cspace_augment_many: cap_info(budget) failed");
    };

    // Every seeded page except the directory page backs a leaf; slot 0 of
    // the first leaf is the null slot, and the IPC receive reserve stays
    // free behind the general inserts.
    let Ok(probe) = cap_create_endpoint(memory)
    else
    {
        cap_delete(cspace).ok();
        return Err("retype::cspace_augment_many: cap_create_endpoint failed");
    };
    let expected_copies =
        (SEEDED - DIRECTORY_PAGES) * SLOTS_PER_LEAF - 1 - syscall_abi::CSPACE_IPC_RECV_RESERVE;
    let mut copies = 0u64;
    let mut terminal = 0i64;
    for _ in 0..=expected_copies
    {
        match cap_copy(probe, cspace, 1)
        {
            Ok(_) => copies = copies.saturating_add(1),
            Err(e) =>
            {
                terminal = e;
                break;
            }
        }
    }

    // Deleting the CSpace reclaims the copies and every donation wholesale.
    cap_delete(cspace).ok();
    cap_delete(probe).ok();
    let after = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::cspace_augment_many: cap_info(after) failed")?;

    if augment_failures != 0
    {
        return Err("retype::cspace_augment_many: a donation past the inline records failed");
    }
    if budget != SEEDED * PAGE
    {
        return Err(
            "retype::cspace_augment_many: budget != SEEDED pages (mirrors RECORDS_PER_PAGE)",
        );
    }
    if copies != expected_copies || terminal != SYS_OUT_OF_MEMORY
    {
        return Err("retype::cspace_augment_many: seeded pages did not back exactly their slots");
    }
    if after != baseline
    {
        return Err(
            "retype::cspace_augment_many: delete did not return every donation to the Memory cap",
        );
    }
    Ok(())
}

/// The scratch VA of region `i`, `stride` bytes above region `i - 1` from
/// `TEST_VA_BASE`; `None` when it does not fit a `u64`.
fn region_va(i: u64, stride: u64) -> Option<u64>
{
    i.checked_mul(stride)
        .and_then(|offset| TEST_VA_BASE.checked_add(offset))
}

/// Map `frame` once at each of `regions` scratch VAs `stride` apart from
/// `TEST_VA_BASE` in `aspace`; returns how many maps failed.
fn map_regions(frame: u64, aspace: u64, regions: u64, stride: u64) -> u32
{
    let mut failures = 0u32;
    for i in 0..regions
    {
        let Some(va) = region_va(i, stride)
        else
        {
            failures = failures.saturating_add(1);
            continue;
        };
        // SAFETY: `TEST_VA_BASE + i * stride` is a scratch VA (crate docs
        // § Scratch VAs), so the span holds no Rust object or IPC page of
        // ktest.
        if unsafe { mem_map(frame, aspace, va, 0, 1, MAP_WRITABLE) }.is_err()
        {
            failures = failures.saturating_add(1);
        }
    }
    failures
}

/// Undo [`map_regions`] with reclaiming unmaps; returns how many failed.
fn reclaim_regions(aspace: u64, regions: u64, stride: u64) -> u32
{
    let mut failures = 0u32;
    for i in 0..regions
    {
        let Some(va) = region_va(i, stride)
        else
        {
            failures = failures.saturating_add(1);
            continue;
        };
        // SAFETY: `TEST_VA_BASE + i * stride` is a scratch VA (crate docs
        // § Scratch VAs), so the span holds no Rust object or IPC page of
        // ktest.
        if unsafe { mem_unmap_reclaim(aspace, va, 1) }.is_err()
        {
            failures = failures.saturating_add(1);
        }
    }
    failures
}

/// The address-space pool spills its donation records as the `CSpace` pool
/// does ([`cspace_augment_many`]). Pages described by spilled records serve
/// as page tables: the free list is LIFO, so fresh mappings draw first on the
/// newest donations (described by the second record page) and, once the
/// pages it describes are used up, on donations the first record page
/// describes. Every table a reclaiming unmap frees must be credited back, so
/// the budget returns exactly to its post-donation value, and the delete
/// returns every donation.
pub fn aspace_augment_many(ctx: &TestContext) -> TestResult
{
    const PAGE: u64 = syscall_abi::PAGE_SIZE;
    // Donations 16 and 143 open the two record pages (127 records each, as
    // above), so the newest describes the last fourteen donations.
    const DONATIONS: u64 = 157;
    const RECORD_PAGES: u64 = 2;
    const SEEDED: u64 = DONATIONS - RECORD_PAGES;
    // Each region at a 1 GiB stride costs at least two fresh intermediate
    // tables in every paging mode, so twelve regions consume more than the
    // fourteen pages the newest record page describes.
    const REGIONS: u64 = 12;
    const REGION_STRIDE: u64 = 0x4000_0000;
    let memory = ctx.memory_base;
    // The mapped pages come from a frame-pool cap: `mem_map` refuses the
    // region of `memory` that the retypes below consume.
    let scratch = ScratchFrame::alloc()?;
    let frame = scratch.0;

    // init_pages = 2 → wrapper + root PT: empty pool, zero budget.
    let created = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::aspace_augment_many: cap_info(baseline) failed")
        .and_then(|baseline| {
            cap_create_aspace(memory, 0, 2)
                .map(|aspace| (baseline, aspace))
                .map_err(|_| "retype::aspace_augment_many: cap_create_aspace failed")
        });
    let (baseline, aspace) = match created
    {
        Ok(pair) => pair,
        Err(e) =>
        {
            // SAFETY: nothing mapped the frame yet.
            unsafe { scratch.release() };
            return Err(e);
        }
    };
    let mut augment_failures = 0u32;
    for _ in 0..DONATIONS
    {
        if cap_create_aspace(memory, aspace, 1).is_err()
        {
            augment_failures = augment_failures.saturating_add(1);
        }
    }
    let Ok(budget) = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
    else
    {
        cap_delete(aspace).ok();
        // SAFETY: nothing mapped the frame yet.
        unsafe { scratch.release() };
        return Err("retype::aspace_augment_many: cap_info(budget) failed");
    };

    let map_failures = map_regions(frame, aspace, REGIONS, REGION_STRIDE);
    let Ok(after_map) = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET)
    else
    {
        // The frame's mappings go with the address space, before the release.
        let deleted = cap_delete(aspace);
        if deleted.is_ok()
        {
            // SAFETY: the address space the frame was mapped into is destroyed.
            unsafe { scratch.release() };
        }
        return Err("retype::aspace_augment_many: cap_info(after map) failed");
    };
    let reclaim_failures = reclaim_regions(aspace, REGIONS, REGION_STRIDE);
    let after_reclaim = cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET);

    cap_delete(aspace).ok();
    // SAFETY: the address space the frame was mapped into is destroyed.
    unsafe { scratch.release() };
    let after_reclaim =
        after_reclaim.map_err(|_| "retype::aspace_augment_many: cap_info(after reclaim) failed")?;
    let after = cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::aspace_augment_many: cap_info(after) failed")?;

    if augment_failures != 0
    {
        return Err("retype::aspace_augment_many: a donation past the inline records failed");
    }
    if budget != SEEDED * PAGE
    {
        return Err(
            "retype::aspace_augment_many: budget != SEEDED pages (mirrors RECORDS_PER_PAGE)",
        );
    }
    if map_failures != 0 || after_map > budget.saturating_sub(2 * REGIONS * PAGE)
    {
        return Err("retype::aspace_augment_many: mappings did not draw two tables per region");
    }
    if reclaim_failures != 0 || after_reclaim != budget
    {
        return Err(
            "retype::aspace_augment_many: reclaiming unmaps did not credit every table back",
        );
    }
    if after != baseline
    {
        return Err(
            "retype::aspace_augment_many: delete did not return every donation to the Memory cap",
        );
    }
    Ok(())
}

// ── Page-pool latency ───────────────────────────────────────────────────────
//
// A pool's teardown returns every donation, its seeding pushes every donated
// page, and an explicit placement's pre-grow materialises every leaf below its
// slot, inside one syscall whose length the caller chooses; the kernel takes
// interrupts between the batches of each
// (core/kernel/docs/capability-internals.md § Storage: Hybrid Radix Directory,
// § Donation Records and § Teardown). The `crate::latency` rig makes each
// call on one CPU while it probes that CPU with TLB shootdowns from another.
// A kernel that masks interrupts for the whole call fails the teardown cases,
// whose returns each walk the source's page free list, on both of the rig's
// checks, and the seeding and placement cases, which are short, on the
// acknowledgement inside one of several calls.

/// One-page holes the teardown cases leave on the source's page free list
/// below every donation of the target: a teardown that returns each donation
/// through its own walk of the list from its head passes all of them per
/// donation.
const LAT_HOLES: u64 = 20_000;
/// One-page donations of the teardown cases' target.
const LAT_DONATIONS: u64 = 10_000;
/// Pages the latency cases split off `memory_base`: a hole and a kept
/// neighbour per hole, the donations, and a guard page above them that keeps
/// their returns off the source's bump frontier.
const LAT_SOURCE_PAGES: u64 = 2 * LAT_HOLES + LAT_DONATIONS + 1;
/// The explicit slot the placement case copies into, in a fresh `CSpace`:
/// the pre-grow materialises every leaf through its own
/// (`LAT_PLACE_SLOT / CSPACE_SLOTS_PER_PAGE + 1`, 9,363) and their directory
/// pages, in 147 batches of the kernel's `MAX_GROW_LEAVES_PER_HOLD` (64)
/// leaves.
const LAT_PLACE_SLOT: u32 = 1 << 19;

/// Split `LAT_SOURCE_PAGES` pages off the top of `memory_base`, after checking
/// that it has them available.
fn split_latency_source(ctx: &TestContext) -> Result<u64, &'static str>
{
    const PAGE: u64 = syscall_abi::PAGE_SIZE;
    let need = LAT_SOURCE_PAGES * PAGE;
    let available = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::pool_latency: cap_info(memory_base available) failed")?;
    let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
        .map_err(|_| "retype::pool_latency: cap_info(memory_base size) failed")?;
    crate::log_u64(
        "ktest: pool_latency memory_base_available_pages=",
        available / PAGE,
    );
    crate::log_u64("ktest: pool_latency source_pages=", LAT_SOURCE_PAGES);
    if available < need
    {
        return Err("retype::pool_latency: memory_base has fewer pages available than the source");
    }
    let keep = size
        .checked_sub(need)
        .ok_or("retype::pool_latency: the source is larger than memory_base")?;
    memory_split(ctx.memory_base, keep)
        .map_err(|_| "retype::pool_latency: memory_split(memory_base) failed")
}

/// Merge `source` back into `memory_base` once every page has returned to it.
fn merge_latency_source(ctx: &TestContext, source: u64) -> TestResult
{
    let available = cap_info(source, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "retype::pool_latency: cap_info(source) failed")?;
    if available != LAT_SOURCE_PAGES * syscall_abi::PAGE_SIZE
    {
        return Err("retype::pool_latency: a page did not return to the source");
    }
    memory_merge(ctx.memory_base, source)
        .map_err(|_| "retype::pool_latency: memory_merge(memory_base, source) failed")
}

/// The caps a teardown case holds, deleted on drop if still held.
struct TeardownFixture
{
    holes: u64,
    kept: u64,
    target: u64,
}

impl Drop for TeardownFixture
{
    fn drop(&mut self)
    {
        for cap in [self.target, self.holes, self.kept]
        {
            if cap != 0
            {
                cap_delete(cap).ok();
            }
        }
    }
}

/// Build the teardown fixture on `source`: `LAT_HOLES` pairs of one-page
/// donations, one to `holes` and one to `kept`, then `LAT_DONATIONS` one-page
/// donations to the target, an object of kind `target` created from
/// `memory_base`, and a guard donation to `kept`; then delete `holes`, which
/// leaves its pages free below the target's.
fn build_teardown_fixture(
    ctx: &TestContext,
    source: u64,
    target: TeardownTarget,
    fixture: &mut TeardownFixture,
) -> TestResult
{
    let memory = ctx.memory_base;
    fixture.holes =
        cap_create_cspace(memory, 0, 1).map_err(|_| "retype::pool_latency: create holes failed")?;
    fixture.kept =
        cap_create_cspace(memory, 0, 1).map_err(|_| "retype::pool_latency: create kept failed")?;
    for _ in 0..LAT_HOLES
    {
        cap_create_cspace(source, fixture.holes, 1)
            .and_then(|_| cap_create_cspace(source, fixture.kept, 1))
            .map_err(|_| "retype::pool_latency: a hole or neighbour donation failed")?;
    }
    fixture.target = match target
    {
        TeardownTarget::AddressSpace => cap_create_aspace(memory, 0, 2),
        TeardownTarget::CSpace => cap_create_cspace(memory, 0, 1),
    }
    .map_err(|_| "retype::pool_latency: create the target failed")?;
    for _ in 0..LAT_DONATIONS
    {
        match target
        {
            TeardownTarget::AddressSpace => cap_create_aspace(source, fixture.target, 1),
            TeardownTarget::CSpace => cap_create_cspace(source, fixture.target, 1),
        }
        .map_err(|_| "retype::pool_latency: a donation to the target failed")?;
    }
    cap_create_cspace(source, fixture.kept, 1)
        .map_err(|_| "retype::pool_latency: the guard donation failed")?;
    let holes = core::mem::take(&mut fixture.holes);
    cap_delete(holes).map_err(|_| "retype::pool_latency: delete holes failed")
}

/// The kind of object a teardown case deletes.
#[derive(Clone, Copy)]
enum TeardownTarget
{
    CSpace,
    AddressSpace,
}

/// Delete a target of kind `target` carrying `LAT_DONATIONS` one-page
/// donations above `LAT_HOLES` free one-page holes of their Memory object, on
/// a worker CPU, while probing that CPU with TLB shootdowns.
fn teardown_case(ctx: &TestContext, target: TeardownTarget, call: &'static str) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let source = split_latency_source(ctx)?;
    let measured = (|| {
        let mut fixture = TeardownFixture {
            holes: 0,
            kept: 0,
            target: 0,
        };
        build_teardown_fixture(ctx, source, target, &mut fixture)?;
        let measured = latency::measure_call(ctx, Call::Delete(fixture.target));
        // The fixture's drop deletes the target unless the worker's delete
        // consumed it, whether or not the measure itself succeeded.
        if latency::worker_results().map(|r| r.0) == Some(0)
        {
            fixture.target = 0;
        }
        let measured = measured?;
        if measured.result != 0
        {
            return Err("retype::pool_latency: the worker's delete of the target failed");
        }
        Ok(measured)
    })();
    let merged = merge_latency_source(ctx, source);
    latency::check_measured(call, &measured?)?;
    merged
}

/// Deleting a `CSpace` that carries ten thousand one-page donations, above a
/// free list of `LAT_HOLES` holes in their Memory object, takes interrupts
/// throughout.
pub fn cspace_teardown_takes_interrupts(ctx: &TestContext) -> TestResult
{
    teardown_case(
        ctx,
        TeardownTarget::CSpace,
        "ktest: pool_latency call=cspace_delete",
    )
}

/// As [`cspace_teardown_takes_interrupts`], for an address space.
pub fn aspace_teardown_takes_interrupts(ctx: &TestContext) -> TestResult
{
    teardown_case(
        ctx,
        TeardownTarget::AddressSpace,
        "ktest: pool_latency call=aspace_delete",
    )
}

/// Measure one seeding call `op` from `source` and delete the pool it
/// created, whether or not the measure itself succeeded, so the source can
/// merge back. A failed measure reports its own error, not the cleanup's.
fn seed_once(ctx: &TestContext, call: Call) -> Result<Measured, &'static str>
{
    let measured = latency::measure_call(ctx, call);
    let deleted =
        match latency::worker_results()
            .map(|r| r.0)
            .filter(|&r| r != u64::MAX)
        {
            Some(created) => cap_delete(created)
                .map_err(|_| "retype::pool_latency: delete the seeded pool failed"),
            None => Ok(()),
        };
    let m = measured?;
    deleted?;
    if m.result == u64::MAX
    {
        return Err("retype::pool_latency: the worker's create failed");
    }
    Ok(m)
}

/// Creating a `CSpace`, then an address space, whose one donation seeds the
/// whole latency source takes interrupts throughout: of up to
/// [`latency::ATTEMPTS`] conclusive calls of each kind, made within
/// [`latency::ATTEMPT_BUDGET_US`], one sees a probe acknowledged inside it.
pub fn pool_seeding_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let source = split_latency_source(ctx)?;
    let calls = [
        (
            Call::CreateCSpace {
                memory: source,
                pages: LAT_SOURCE_PAGES,
            },
            "ktest: pool_latency call=cspace_create",
        ),
        (
            Call::CreateAspace {
                memory: source,
                pages: LAT_SOURCE_PAGES,
            },
            "ktest: pool_latency call=aspace_create",
        ),
    ];
    let measured = (|| {
        let mut all = [const { None }; 2];
        for (slot, &(call, _)) in all.iter_mut().zip(&calls)
        {
            *slot = Some(latency::attempt_until_acked(|| seed_once(ctx, call))?);
        }
        Ok::<_, &'static str>(all)
    })();
    let merged = merge_latency_source(ctx, source);
    for (m, &(_, line)) in measured?.iter().zip(&calls)
    {
        if let Some(m) = m
        {
            latency::check_measured(line, m)?;
        }
    }
    merged
}

/// Measure one copy of `notification` to `LAT_PLACE_SLOT` of a fresh
/// `CSpace` whose pool holds the `pool_pages` the placement's pre-grow
/// spends, and delete the `CSpace`, whether or not the measure itself
/// succeeded. A failed measure reports its own error, not the cleanup's.
fn place_once(
    ctx: &TestContext,
    notification: u64,
    pool_pages: u64,
) -> Result<Measured, &'static str>
{
    // init_pages = 1: the wrapper alone, so the pool is exactly the donation.
    let cspace = cap_create_cspace(ctx.memory_base, 0, 1)
        .map_err(|_| "retype::placement_latency: cap_create_cspace failed")?;
    let measured = cap_create_cspace(ctx.memory_base, cspace, pool_pages)
        .map_err(|_| "retype::placement_latency: augment failed")
        .and_then(|_| {
            latency::measure_call(
                ctx,
                Call::CopyAt {
                    cap: notification,
                    cspace,
                    slot: LAT_PLACE_SLOT,
                    rights: RIGHTS_NTF_NOTIFY,
                },
            )
        });
    let deleted =
        cap_delete(cspace).map_err(|_| "retype::placement_latency: cap_delete(cspace) failed");
    let m = measured?;
    deleted?;
    if m.result == u64::MAX
    {
        return Err("retype::placement_latency: the worker's placement failed");
    }
    Ok(m)
}

/// An explicit placement through `SYS_CAP_COPY` at `LAT_PLACE_SLOT` of a
/// fresh `CSpace` takes interrupts throughout its pre-grow, which grows every
/// leaf below that slot: of up to [`latency::ATTEMPTS`] conclusive placements,
/// made within [`latency::ATTEMPT_BUDGET_US`], one sees a probe acknowledged
/// inside it, and no probe waits past `latency::LATENCY_BOUND_US`. A kernel that masks interrupts
/// for the whole pre-grow acknowledges a probe only once the placement returns.
pub fn explicit_placement_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let pool_pages = pages_to_cover(LAT_PLACE_SLOT);
    let notification = cap_create_notification(ctx.memory_base)
        .map_err(|_| "retype::placement_latency: cap_create_notification failed")?;
    let measured = latency::attempt_until_acked(|| place_once(ctx, notification, pool_pages));
    let deleted = cap_delete(notification)
        .map_err(|_| "retype::placement_latency: cap_delete(notification) failed");
    let m = measured?;
    deleted?;
    latency::check_measured("ktest: pool_latency call=cap_copy_explicit_slot", &m)
}
