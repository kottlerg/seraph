// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/sysinfo.rs

//! Tier 1 tests for system info syscalls.
//!
//! Covers: `SYS_SYSTEM_INFO` (every `SystemInfoType` variant, and an unknown
//! discriminant). `EndpointRetypeBytes` and `ThreadRetypeBytes` are each
//! checked against the creation they fund. `SpeculationControls` is read here
//! for its views and their refusals; x86-64's `integration::speculation_controls` checks the words
//! against each other on every CPU. `InstructionCacheSyncs` is read here for the boot's sync of
//! ktest's own image; its rise across each runtime call site is checked by
//! `integration::thread_memory` and `unit::retype`'s code stub. `SmtSibling` is
//! read here for its range; `integration::smt_siblings` checks each ring against
//! the core each CPU reports. `IdleHalts` is read here across sleeps of a
//! thread pinned to CPU 0, and for its per-thread, per-CPU mark: a new
//! thread's first call and a moved thread's call; the benchmark harnesses read
//! it around their timed samples (shared/bench/README.md § Idle halts).
//! `FairTicks` is read here across spins of a thread pinned to CPU 0, and
//! for the same per-thread, per-CPU mark; `integration::fair_wake_behind_callers`
//! reads it across each round of a pinned sleeper.
//! `LateTicks` is read here for its words, for the same per-thread, per-CPU
//! cursor, and across event-queue creations whose masked zeroing makes a tick
//! late that must be counted as the guest's.
//! `SchedStages` is read here for the answer each build of the kernel gives;
//! `bench::thread`'s `context_switch_pair` reports its stage means. `NodeCount`,
//! `CpuNode` and `NodeDistance` are read, with their refusals, by
//! `integration::numa_topology`.

use syscall::{
    MAP_WRITABLE, cap_copy, cap_create_cspace, cap_create_endpoint, cap_create_notification,
    cap_create_thread, cap_delete, cap_info, event_queue_create_observed, fair_ticks, idle_halts,
    late_ticks, mem_map, mem_unmap, memory_merge, memory_split, notification_send,
    notification_wait, sched_stages, smt_sibling, speculation_controls, system_info, thread_exit,
    thread_set_affinity, thread_sleep, thread_yield,
};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_MEMORY_SIZE, KERNEL_VERSION, LATE_TICKS_LOST,
    LATE_TICKS_NEXT, LATE_TICKS_SPAN, PAGE_SIZE, RIGHTS_NTF_NOTIFY, SCHED_STAGE_LOCK,
    SCHED_STAGES_ARM, SCHED_STAGES_RESUMES, SCHED_STAGES_SWITCHES, SPECULATION_VIEW_IN_EFFECT,
    SPECULATION_VIEW_INPUTS, SPECULATION_VIEW_SELECTED, SyscallError, SystemInfoType,
};

use core::sync::atomic::{AtomicU64, Ordering};

use crate::{ChildStack, TestContext, TestResult};

// ── SYS_SYSTEM_INFO ───────────────────────────────────────────────────────────

/// `system_info(KernelVersion)` returns the expected version constant.
///
/// The kernel version tracks the Seraph project version. See `KERNEL_VERSION`
/// in `abi/syscall/src/lib.rs` for the encoding and source.
pub fn kernel_version(_ctx: &TestContext) -> TestResult
{
    let ver = system_info(SystemInfoType::KernelVersion as u64)
        .map_err(|_| "system_info(KernelVersion) failed")?;
    if ver != KERNEL_VERSION
    {
        return Err("system_info(KernelVersion) returned unexpected value");
    }
    // Log the version in "vMAJOR.MINOR.PATCH" format for visibility.
    crate::log_version("kernel version ", ver);
    Ok(())
}

/// `system_info(CpuCount)` returns a value ≥ 1.
///
/// The count is the number of CPUs the boot reported, each brought online in
/// Phase 8 (see `core/kernel/docs/initialization.md` § Phase 8: Scheduler and
/// SMP Bringup), so it tracks the QEMU `-smp` setting.
pub fn cpu_count(_ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus == 0
    {
        return Err("system_info(CpuCount) returned 0 (expected at least 1)");
    }
    crate::log_u64("CpuCount=", cpus);
    Ok(())
}

/// `system_info(PageSize)` must return 4096.
pub fn page_size(_ctx: &TestContext) -> TestResult
{
    let sz =
        system_info(SystemInfoType::PageSize as u64).map_err(|_| "system_info(PageSize) failed")?;
    if sz != 4096
    {
        return Err("system_info(PageSize) did not return 4096");
    }
    Ok(())
}

/// `system_info(BootProtocolVersion)` must return the protocol version the
/// running kernel was compiled against ([`boot_protocol::BOOT_PROTOCOL_VERSION`]
/// — ktest builds from the same tree, so the shared constant is the oracle).
pub fn boot_protocol_version(_ctx: &TestContext) -> TestResult
{
    let bpv = system_info(SystemInfoType::BootProtocolVersion as u64)
        .map_err(|_| "system_info(BootProtocolVersion) failed")?;
    if bpv != u64::from(boot_protocol::BOOT_PROTOCOL_VERSION)
    {
        return Err("system_info(BootProtocolVersion) mismatches BOOT_PROTOCOL_VERSION");
    }
    Ok(())
}

/// `system_info` with an unknown discriminant returns `InvalidArgument`.
pub fn unknown_kind_err(_ctx: &TestContext) -> TestResult
{
    let err = system_info(0xFFFF_FFFF);
    if err != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("system_info(unknown kind) did not return InvalidArgument");
    }
    Ok(())
}

/// `system_info(SchedStages)` answers as the kernel's build decides: a
/// kernel without its `sched-stages` feature refuses every word, the arm
/// included, with `InvalidArgument`; one with it answers the arm with 0 and
/// every stage and count word after it, never more register switches closed
/// than switches committed, and refuses the words past the arm
/// (core/kernel/docs/scheduler.md § Stage Breakdown).
pub fn sched_stages_words(_ctx: &TestContext) -> TestResult
{
    let invalid = Err(SyscallError::InvalidArgument as i64);
    match sched_stages(SCHED_STAGES_ARM)
    {
        Ok(0) =>
        {}
        Ok(_) => return Err("sysinfo::sched_stages: the arm returned a non-zero value"),
        Err(e) if e == SyscallError::InvalidArgument as i64 =>
        {
            if sched_stages(SCHED_STAGE_LOCK) != invalid
            {
                return Err("sysinfo::sched_stages: a word answered where the arm was refused");
            }
            return Ok(());
        }
        Err(_) => return Err("sysinfo::sched_stages: the arm failed other than InvalidArgument"),
    }
    for word in SCHED_STAGE_LOCK..SCHED_STAGES_ARM
    {
        if sched_stages(word).is_err()
        {
            return Err("sysinfo::sched_stages: a stage or count word was refused after the arm");
        }
    }
    let resumes =
        sched_stages(SCHED_STAGES_RESUMES).map_err(|_| "sysinfo::sched_stages: resumes refused")?;
    let switches = sched_stages(SCHED_STAGES_SWITCHES)
        .map_err(|_| "sysinfo::sched_stages: switches refused")?;
    if resumes > switches
    {
        return Err("sysinfo::sched_stages: more register switches closed than committed");
    }
    if sched_stages(SCHED_STAGES_ARM + 1) != invalid || sched_stages(u64::MAX) != invalid
    {
        return Err("sysinfo::sched_stages: a word past the arm was not refused");
    }
    Ok(())
}

/// `system_info(ElapsedUs)` returns a positive, monotonically increasing value.
pub fn elapsed_us(_ctx: &TestContext) -> TestResult
{
    let t0 = system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "system_info(ElapsedUs) first call failed")?;
    if t0 == 0
    {
        return Err("system_info(ElapsedUs) returned 0 (expected > 0)");
    }

    // Second call must be >= first (monotonic).
    let t1 = system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "system_info(ElapsedUs) second call failed")?;
    if t1 < t0
    {
        return Err("system_info(ElapsedUs) not monotonic (second < first)");
    }
    Ok(())
}

/// `system_info(CurrentCpu)` returns a CPU index < `CpuCount`.
///
/// The return value MUST be a valid CPU id. Used by affinity / migration
/// tests to observe which CPU a thread runs on; this test exercises the
/// query itself.
pub fn current_cpu(_ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    let cpu = system_info(SystemInfoType::CurrentCpu as u64)
        .map_err(|_| "system_info(CurrentCpu) failed")?;
    if cpu >= cpus
    {
        return Err("system_info(CurrentCpu) returned an out-of-range CPU id");
    }
    crate::log_u64("CurrentCpu=", cpu);
    Ok(())
}

/// `system_info(CpuCount)` returns ≥ 2 when the kernel was booted with SMP.
///
/// Requires QEMU `-smp N` with N ≥ 2. Skips with a log message rather than
/// failing if only one CPU is online, so single-CPU runs stay green.
pub fn cpu_count_smp(_ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("sysinfo::cpu_count_smp SKIP (boot with -smp N for SMP test)");
        return Ok(());
    }
    crate::log_u64("SMP CpuCount=", cpus);
    Ok(())
}

/// `system_info(UserVaTop)` returns one of the supported modes' user tops,
/// and it is the address `mem_map` refuses from: a map at it fails with
/// `InvalidAddress`, a map of the page below it does not.
///
/// ruststd sizes a process's heap and reservation-arena zones from this
/// value (`process_layout::growth_zones`), so a value above the real
/// gate would put those zones where every map fails.
pub fn user_va_top(ctx: &TestContext) -> TestResult
{
    let top = system_info(SystemInfoType::UserVaTop as u64)
        .map_err(|_| "system_info(UserVaTop) failed")?;
    // Sv39, x86-64 4-level (top page unmappable), Sv48, x86-64 5-level
    // (top page unmappable), Sv57.
    if ![
        1 << 38,
        (1 << 47) - PAGE_SIZE,
        1 << 47,
        (1 << 56) - PAGE_SIZE,
        1 << 56,
    ]
    .contains(&top)
    {
        return Err("system_info(UserVaTop) is no supported mode's user top");
    }
    crate::log_u64("UserVaTop=", top);

    let memory_cap =
        crate::frame_pool::alloc().ok_or("sysinfo::user_va_top: frame pool exhausted")?;
    // SAFETY: `top` is at the user-half gate, which the kernel refuses (the
    // test's premise), so the call maps nothing.
    let at_top = unsafe { mem_map(memory_cap, ctx.aspace_cap, top, 0, 1, MAP_WRITABLE) };
    let below = top
        .checked_sub(PAGE_SIZE)
        .ok_or("sysinfo::user_va_top: UserVaTop is below one page")?;
    // SAFETY: `below` is a ktest scratch page (the top page of the user half,
    // or on x86-64 one of its top two; see the crate's § Scratch VAs): tests
    // run one at a time and none leaves a scratch page mapped, so nothing
    // lives there, and no reference into it is formed.
    let under_top = unsafe { mem_map(memory_cap, ctx.aspace_cap, below, 0, 1, MAP_WRITABLE) };
    if under_top.is_ok()
    {
        // SAFETY: the page was mapped just above and nothing references it.
        let _ = unsafe { mem_unmap(ctx.aspace_cap, below, 1) };
    }
    // SAFETY: memory_cap came from the pool and no mapping of it remains.
    unsafe { crate::frame_pool::free(memory_cap) };

    if at_top != Err(SyscallError::InvalidAddress as i64)
    {
        return Err("mem_map at UserVaTop did not fail with InvalidAddress");
    }
    // The page below the gate may still fail for want of page-table budget,
    // but never on the address.
    if under_top == Err(SyscallError::InvalidAddress as i64)
    {
        return Err("mem_map of the page below UserVaTop failed with InvalidAddress");
    }
    Ok(())
}

/// `system_info(StackHighWater)` answers each stack class with a depth inside
/// that class's stack, and refuses an unknown class with `InvalidArgument`.
///
/// Tier 1 runs on a fresh boot, so every depth is a partial one; the Tier S
/// `stress::stack_depth` cell reports them after the stress tier.
pub fn stack_high_water_classes(_ctx: &TestContext) -> TestResult
{
    use syscall::stack_high_water;
    use syscall_abi::{STACK_CLASS_HANDOFF, STACK_CLASS_IDLE, STACK_CLASS_THREAD};

    let kernel_stack = crate::KERNEL_STACK_BYTES;
    // The calling thread's own stack is in use, so the thread class reads
    // above zero; an idle stack has at least run its idle loop.
    let thread = stack_high_water(STACK_CLASS_THREAD)
        .map_err(|_| "sysinfo::stack_high_water: thread class failed")?;
    if thread == 0 || thread >= kernel_stack
    {
        return Err("sysinfo::stack_high_water: thread depth outside (0, stack size)");
    }
    let idle = stack_high_water(STACK_CLASS_IDLE)
        .map_err(|_| "sysinfo::stack_high_water: idle class failed")?;
    if idle == 0 || idle >= kernel_stack
    {
        return Err("sysinfo::stack_high_water: idle depth outside (0, stack size)");
    }
    let handoff = stack_high_water(STACK_CLASS_HANDOFF)
        .map_err(|_| "sysinfo::stack_high_water: handoff class failed")?;
    if handoff == 0 || handoff >= boot_protocol::layout::HANDOFF_STACK_BYTES as u64
    {
        return Err("sysinfo::stack_high_water: handoff depth outside (0, stack size)");
    }
    if stack_high_water(3) != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("sysinfo::stack_high_water: unknown class not refused");
    }
    Ok(())
}

/// `system_info(ThreadRetypeBytes)` is what one thread creation consumes: a
/// Memory cap of exactly that many bytes funds one `cap_create_thread` and is
/// left with nothing, and a cap one page short is refused.
///
/// procmgr, init and ruststd size every Thread slab from this value, and the
/// kernel sizes the slot from the boot CPU's extended-state area, so a
/// selector that disagreed with the slot would fail or overrun every spawn.
pub fn thread_retype_bytes_funds_one_thread(ctx: &TestContext) -> TestResult
{
    let bytes = system_info(SystemInfoType::ThreadRetypeBytes as u64)
        .map_err(|_| "system_info(ThreadRetypeBytes) failed")?;
    // The guard page below the kernel stack, the kernel stack (four pages),
    // the wrapper and TCB page, and a save area of at least one page, all
    // whole pages: the bound catches a slot without its guard when the save
    // area is one page.
    if bytes % PAGE_SIZE != 0 || bytes < 7 * PAGE_SIZE
    {
        return Err("system_info(ThreadRetypeBytes) is not a slot of seven or more whole pages");
    }
    crate::log_u64("ThreadRetypeBytes=", bytes);
    let pages = bytes / PAGE_SIZE;

    let short = split_top(
        ctx,
        pages
            .checked_sub(1)
            .ok_or("sysinfo::thread_retype_bytes: no pages in a slot")?,
    )?;
    let refused = cap_create_thread(short, ctx.aspace_cap, ctx.cspace_cap, 0, 0);
    if let Ok(thread) = refused
    {
        let _ = cap_delete(thread);
    }
    memory_merge(ctx.memory_base, short)
        .map_err(|_| "sysinfo::thread_retype_bytes: memory_merge of the short grant failed")?;
    if refused.is_ok()
    {
        return Err("cap_create_thread succeeded from a grant one page short of ThreadRetypeBytes");
    }

    let exact = split_top(ctx, pages)?;
    let made = cap_create_thread(exact, ctx.aspace_cap, ctx.cspace_cap, 0, 0);
    let left = cap_info(exact, CAP_INFO_MEMORY_AVAILABLE);
    if let Ok(thread) = made
    {
        let _ = cap_delete(thread);
    }
    memory_merge(ctx.memory_base, exact)
        .map_err(|_| "sysinfo::thread_retype_bytes: memory_merge of the exact grant failed")?;
    if made.is_err()
    {
        return Err("cap_create_thread failed from a grant of exactly ThreadRetypeBytes");
    }
    if left != Ok(0)
    {
        return Err("a thread left bytes in a grant of exactly ThreadRetypeBytes");
    }
    Ok(())
}

/// `system_info(EndpointRetypeBytes)` is what one endpoint creation consumes:
/// the 72 bytes of the object wrapper and the endpoint's state, and a hint
/// byte for every four CPUs of the boot. A Memory cap of whole pages funds as
/// many endpoints as the debit's size class fits in it, is left with nothing,
/// and refuses one more.
///
/// ruststd sizes every endpoint's slab request from this value, and the
/// kernel sizes the endpoint's slot hints from the boot's CPU count, so a
/// selector that disagreed with the slot would fail every endpoint creation
/// or let the hints of one endpoint overrun the next.
pub fn endpoint_retype_bytes_funds_one_endpoint(ctx: &TestContext) -> TestResult
{
    let bytes = system_info(SystemInfoType::EndpointRetypeBytes as u64)
        .map_err(|_| "system_info(EndpointRetypeBytes) failed")?;
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "sysinfo::endpoint_retype_bytes: system_info(CpuCount) failed")?;
    if Some(bytes) != cpus.div_ceil(4).checked_add(72)
    {
        return Err("system_info(EndpointRetypeBytes) is not 72 bytes and two bits per CPU");
    }
    crate::log_u64("EndpointRetypeBytes=", bytes);
    // The kernel's size classes: the 128- and 512-byte bins, whole pages
    // above.
    let class = syscall_abi::retype_class_bytes(bytes);
    let pages = class.div_ceil(PAGE_SIZE);
    let fits = pages
        .saturating_mul(PAGE_SIZE)
        .checked_div(class)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(0);

    let grant = split_top(ctx, pages)?;
    let mut made = [0u64; (PAGE_SIZE / 128) as usize];
    let mut count: usize = 0;
    for slot in made.iter_mut().take(fits)
    {
        let Ok(ep) = cap_create_endpoint(grant)
        else
        {
            break;
        };
        *slot = ep;
        count = count.saturating_add(1);
    }
    let left = cap_info(grant, CAP_INFO_MEMORY_AVAILABLE);
    let refused = cap_create_endpoint(grant);
    if let Ok(ep) = refused
    {
        let _ = cap_delete(ep);
    }
    for &ep in made.iter().take(count)
    {
        let _ = cap_delete(ep);
    }
    memory_merge(ctx.memory_base, grant)
        .map_err(|_| "sysinfo::endpoint_retype_bytes: memory_merge of the grant failed")?;
    if count != fits
    {
        return Err("a grant of whole pages funded fewer endpoints than EndpointRetypeBytes sets");
    }
    if refused.is_ok()
    {
        return Err("cap_create_endpoint succeeded from a grant EndpointRetypeBytes says is spent");
    }
    if left != Ok(0)
    {
        return Err("endpoints left bytes in a grant EndpointRetypeBytes says they fill");
    }
    Ok(())
}

/// `system_info(LiveCSpaceCount)` counts `CSpace` ids in use: at least the
/// root's, one more while a created `CSpace` lives, and back once it is
/// deleted.
///
/// Defect caught: a `CSpace` teardown that does not return its id to the
/// registry (the count stays raised after the delete), or a selector that
/// does not follow creation.
pub fn live_cspace_count(ctx: &TestContext) -> TestResult
{
    let count = || {
        system_info(SystemInfoType::LiveCSpaceCount as u64)
            .map_err(|_| "system_info(LiveCSpaceCount) failed")
    };
    let before = count()?;
    if before == 0
    {
        return Err("system_info(LiveCSpaceCount) does not count ktest's own CSpace");
    }
    let cs = cap_create_cspace(ctx.memory_base, 0, 4)
        .map_err(|_| "sysinfo::live_cspace_count: cap_create_cspace failed")?;
    let during = count();
    cap_delete(cs).map_err(|_| "sysinfo::live_cspace_count: cap_delete failed")?;
    let after = count()?;
    if Some(during?) != before.checked_add(1)
    {
        return Err("system_info(LiveCSpaceCount) did not count a created CSpace");
    }
    if after != before
    {
        return Err("a CSpace teardown did not return its id (LiveCSpaceCount stayed raised)");
    }
    Ok(())
}

/// Split a virgin grant of `pages` pages off the top of `ctx.memory_base`,
/// for the caller to merge back.
fn split_top(ctx: &TestContext, pages: u64) -> Result<u64, &'static str>
{
    let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
        .map_err(|_| "sysinfo::split_top: cap_info(memory_base) failed")?;
    let at = pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| size.checked_sub(bytes))
        .ok_or("sysinfo::split_top: memory_base too small")?;
    memory_split(ctx.memory_base, at)
        .map_err(|_| "sysinfo::split_top: memory_split(memory_base) failed")
}

/// `system_info(SpeculationControls)` answers each view where the kernel
/// reports mitigation state (x86-64) and returns `NotSupported` for each where
/// it does not (riscv64); a view past the last returns `InvalidArgument` on
/// both. Where it answers, a selected control is a known
/// `SPECULATION_CONTROL_*` bit and the inputs a known `SPECULATION_INPUT_*`
/// bit.
pub fn speculation_controls_views(_ctx: &TestContext) -> TestResult
{
    let views = [
        SPECULATION_VIEW_INPUTS,
        SPECULATION_VIEW_SELECTED,
        SPECULATION_VIEW_IN_EFFECT,
    ];
    if crate::arch::HAS_SPECULATION_CONTROLS
    {
        let inputs = speculation_controls(SPECULATION_VIEW_INPUTS)
            .map_err(|_| "system_info(SpeculationControls) inputs view failed")?;
        let selected = speculation_controls(SPECULATION_VIEW_SELECTED)
            .map_err(|_| "system_info(SpeculationControls) selected view failed")?;
        speculation_controls(SPECULATION_VIEW_IN_EFFECT)
            .map_err(|_| "system_info(SpeculationControls) in-effect view failed")?;
        if inputs & !syscall_abi::SPECULATION_INPUT_ALL != 0
        {
            return Err("system_info(SpeculationControls) inputs carry an undefined bit");
        }
        if selected & !syscall_abi::SPECULATION_CONTROL_ALL != 0
        {
            return Err("system_info(SpeculationControls) selection carries an undefined bit");
        }
    }
    else
    {
        for view in views
        {
            if speculation_controls(view) != Err(SyscallError::NotSupported as i64)
            {
                return Err("system_info(SpeculationControls) did not return NotSupported");
            }
        }
    }
    if speculation_controls(SPECULATION_VIEW_IN_EFFECT + 1)
        != Err(SyscallError::InvalidArgument as i64)
    {
        return Err(
            "system_info(SpeculationControls, unknown view) did not return InvalidArgument",
        );
    }
    Ok(())
}

/// `system_info(SmtSibling)` names a CPU below `CpuCount` for each CPU, and
/// returns `InvalidArgument` for an index at or past it; that each ring is
/// its core's CPUs is `integration::smt_siblings`'s.
pub fn smt_sibling_range(_ctx: &TestContext) -> TestResult
{
    let cpus =
        system_info(SystemInfoType::CpuCount as u64).map_err(|_| "system_info(CpuCount) failed")?;
    for cpu in 0..cpus
    {
        let next = smt_sibling(cpu).map_err(|_| "system_info(SmtSibling) failed")?;
        if next >= cpus
        {
            return Err("system_info(SmtSibling) returned an out-of-range CPU id");
        }
    }
    for past in [cpus, u64::MAX]
    {
        if smt_sibling(past) != Err(SyscallError::InvalidArgument as i64)
        {
            return Err("system_info(SmtSibling, past CpuCount) did not return InvalidArgument");
        }
    }
    Ok(())
}

/// Yields that let the scheduler move a pinned thread to its CPU, as the
/// bench harness's pin bounds them.
const MAX_YIELDS: u32 = 1000;
/// The affinity argument that clears a thread's hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Pin `thread`, the calling thread, to `cpu` and yield until it runs there;
/// `false` when it never did.
fn run_on(thread: u64, cpu: u32) -> Result<bool, &'static str>
{
    thread_set_affinity(thread, cpu).map_err(|_| "sysinfo::idle_halts: pin failed")?;
    let on_cpu = || system_info(SystemInfoType::CurrentCpu as u64) == Ok(u64::from(cpu));
    for _ in 0..MAX_YIELDS
    {
        if on_cpu()
        {
            return Ok(true);
        }
        let _ = thread_yield();
    }
    Ok(on_cpu())
}

/// The sleep of `idle_halts_rise_across_a_sleep`: one tick or more, so a CPU
/// left with nothing to run for it reaches its idle wait.
const IDLE_SLEEP_MS: u64 = 2;
/// Sleeps `idle_halts_rise_across_a_sleep` waits through for a counted halt,
/// 100 ms of measured sleep in all.
const IDLE_SLEEPS: u32 = 50;
/// Sleeps that `sleep_full` takes to make up one duration before it fails:
/// each early return is a coalesced wake the park consumed.
const SLEEP_TRIES: u32 = 8;

/// Sleep the calling thread until `ElapsedUs` has advanced `ms`
/// milliseconds: a sleep that returns early, as `SYS_THREAD_SLEEP` does at
/// once on a pending coalesced wake, is slept again for the rest.
fn sleep_full(ms: u64) -> Result<(), &'static str>
{
    let elapsed = || {
        system_info(SystemInfoType::ElapsedUs as u64)
            .map_err(|_| "sysinfo::idle_halts: system_info(ElapsedUs) failed")
    };
    let start = elapsed()?;
    let duration_us = ms.saturating_mul(1000);
    for _ in 0..SLEEP_TRIES
    {
        let slept_us = elapsed()?.saturating_sub(start);
        if slept_us >= duration_us
        {
            return Ok(());
        }
        thread_sleep(duration_us.saturating_sub(slept_us).div_ceil(1000))
            .map_err(|_| "sysinfo::idle_halts: the sleep failed")?;
    }
    if elapsed()?.saturating_sub(start) >= duration_us
    {
        Ok(())
    }
    else
    {
        Err("sysinfo::idle_halts: no verified sleep, each returned before its duration")
    }
}

/// `system_info(IdleHalts)` counts the halts of the calling CPU's idle
/// thread since the caller's previous call on that CPU: a thread pinned to
/// CPU 0 that calls and then sleeps leaves the CPU nothing of its own to run,
/// and a sleep in which CPU 0's idle loop reaches its wait returns a count
/// above zero. The idle loop counts each wait before it takes it, so CPU 0
/// reaching its wait once in a sleep is enough.
///
/// One sleep does not guarantee that: the sleep's wake can be queued on CPU 0
/// before its idle loop reaches the wait, when another thread runs on CPU 0
/// for the whole sleep, when interrupt or reclaim work holds the idle loop
/// short of its wait, or when a host holds the virtual CPU off, and the count
/// is then rightly zero. The test therefore sleeps up to `IDLE_SLEEPS`
/// times, each for its full duration by `ElapsedUs`, and fails only when
/// none of them counted a halt; a pass that took more than one sleep logs how
/// many it took, so a change that makes the idle loop rarely reach its wait
/// shows in the boot log. The bound absorbs only sleeps in which CPU 0 did
/// not reach its wait, which no counter could count.
///
/// Defect caught: a halt the idle loop does not count, which no sleep then
/// shows, and which lets a benchmark's timed window idle with no sign of it
/// in the window's result line. A query that reads another CPU's count is not
/// caught here: the other CPUs idle through the sleeps too, so their counts
/// rise as CPU 0's would.
pub fn idle_halts_rise_across_a_sleep(ctx: &TestContext) -> TestResult
{
    let outcome = if run_on(ctx.thread_cap, 0)?
    {
        // Pinned to CPU 0 and running there, the thread marks CPU 0; the
        // call's value (`InvalidState` when the thread has not called on CPU
        // 0 before) is not read. Each later call answers for the sleep before
        // it and marks the CPU again.
        let _ = idle_halts();
        let mut outcome =
            Err("system_info(IdleHalts) counted no halt across 50 verified sleeps of 2 ms");
        for sleeps in 1..=IDLE_SLEEPS
        {
            if let Err(e) = sleep_full(IDLE_SLEEP_MS)
            {
                outcome = Err(e);
                break;
            }
            match idle_halts()
            {
                Ok(0) =>
                {}
                Ok(_) =>
                {
                    if sleeps > 1
                    {
                        crate::log_u64("idle_halts: halt counted after sleeps=", u64::from(sleeps));
                    }
                    outcome = Ok(());
                    break;
                }
                Err(_) =>
                {
                    outcome = Err("sysinfo::idle_halts: the read after a sleep failed");
                    break;
                }
            }
        }
        outcome
    }
    else
    {
        Err("sysinfo::idle_halts: the thread never ran on CPU 0")
    };
    let _ = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    outcome
}

/// Bit the `mark_per_thread_and_cpu` child always sends, so that its
/// notification is never empty.
const MARK_CHILD_RAN: u64 = 1 << 0;
/// Bit the child sends when its first call returned `InvalidState`.
const MARK_CHILD_FIRST_UNMARKED: u64 = 1 << 1;
/// Bit the child sends when its second call returned a count.
const MARK_CHILD_SECOND_ANSWERED: u64 = 1 << 2;

/// The `SystemInfoType` discriminant the `mark_per_thread_and_cpu` child
/// queries, stored before the child starts.
static MARK_QUERY: AtomicU64 = AtomicU64::new(0);

/// The child's stack; one child runs on it at a time, and it has exited when
/// the test returns.
static mut STACK_MARK: ChildStack = ChildStack::ZERO;

/// `mark_per_thread_and_cpu`'s child, pinned to CPU 0: makes the
/// [`MARK_QUERY`] query twice and reports both outcomes on `sig`.
extern "C" fn mark_child(sig: u64) -> !
{
    let query = MARK_QUERY.load(Ordering::Acquire);
    let first = system_info(query);
    let second = system_info(query);
    let mut bits = MARK_CHILD_RAN;
    if first == Err(SyscallError::InvalidState as i64)
    {
        bits |= MARK_CHILD_FIRST_UNMARKED;
    }
    if second.is_ok()
    {
        bits |= MARK_CHILD_SECOND_ANSWERED;
    }
    notification_send(sig, bits).ok();
    thread_exit()
}

/// `system_info(IdleHalts)` answers only across two calls of one thread on
/// one CPU: a new thread's first call, and a call after the thread's previous
/// call ran on another CPU, return `InvalidState` and mark the CPU, and the
/// next call there returns a count.
///
/// Defect caught: a Thread retype that leaves a mark naming CPU 0, as zeroed
/// memory or a dead thread's TCB would (the new thread would read a
/// difference from a count it never took), or a mark not tied to its CPU (a
/// moved thread would read the difference of two CPUs' counts).
pub fn idle_halts_mark_per_thread_and_cpu(ctx: &TestContext) -> TestResult
{
    mark_per_thread_and_cpu(ctx, SystemInfoType::IdleHalts)
}

/// `system_info(FairTicks)` answers only across two calls of one thread on
/// one CPU, as `IdleHalts` does: a new thread's first call, and a call after
/// the thread's previous call ran on another CPU, return `InvalidState` and
/// mark the CPU, and the next call there returns a count.
///
/// Defect caught: a Thread retype that leaves a fair-tick mark naming CPU 0
/// (a new thread would read a CPU's fair clock since boot, a count from
/// before it existed), or a mark not tied to its CPU (a moved thread would
/// read the difference of two CPUs' fair clocks).
pub fn fair_ticks_mark_per_thread_and_cpu(ctx: &TestContext) -> TestResult
{
    mark_per_thread_and_cpu(ctx, SystemInfoType::FairTicks)
}

/// The mark contract of the per-thread, per-CPU count query `query`: a new
/// thread's two calls, then the calling thread's calls across a move from
/// CPU 0 to CPU 1.
fn mark_per_thread_and_cpu(ctx: &TestContext, query: SystemInfoType) -> TestResult
{
    MARK_QUERY.store(query as u64, Ordering::Release);
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "sysinfo::mark: create_notification failed")?;
    let mut child =
        crate::spawn::new_child(ctx).map_err(|_| "sysinfo::mark: spawn::new_child failed")?;
    let child_sig = cap_copy(sig, child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "sysinfo::mark: cap_copy of the notification failed")?;
    // SAFETY: `STACK_MARK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_MARK)) };
    // SAFETY: the stack is `STACK_MARK`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        crate::spawn::configure_and_start_pinned(&child, mark_child, stack_top, child_sig, 0)
    }
    .map_err(|_| "sysinfo::mark: configure_and_start_pinned failed")?;
    let bits = notification_wait(sig);
    child
        .delete_thread()
        .map_err(|_| "sysinfo::mark: cap_delete of the child failed")?;
    cap_delete(sig).map_err(|_| "sysinfo::mark: cap_delete of the notification failed")?;
    child
        .delete_cspace()
        .map_err(|_| "sysinfo::mark: cap_delete of the child's CSpace failed")?;
    let bits = bits.map_err(|_| "sysinfo::mark: notification_wait failed")?;
    if bits & MARK_CHILD_FIRST_UNMARKED == 0
    {
        return Err("a new thread's first call of a mark query did not return InvalidState");
    }
    if bits & MARK_CHILD_SECOND_ANSWERED == 0
    {
        return Err("a new thread's second call of a mark query on one CPU returned no count");
    }

    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "sysinfo::mark: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("sysinfo::mark_per_thread_and_cpu SKIP (the moved-thread half needs 2 CPUs)");
        return Ok(());
    }
    let outcome = mark_moves(ctx.thread_cap, query as u64);
    let _ = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    outcome
}

/// The moved-thread half of `mark_per_thread_and_cpu`, on `thread`, the
/// calling thread, for the query `query`: a count on CPU 0, `InvalidState`
/// on the first call after the move to CPU 1, and a count on the call after
/// it.
fn mark_moves(thread: u64, query: u64) -> TestResult
{
    if !run_on(thread, 0)?
    {
        return Err("sysinfo::mark: the thread never ran on CPU 0");
    }
    let _ = system_info(query);
    if system_info(query).is_err()
    {
        return Err("a second call of a mark query on one CPU returned no count");
    }
    if !run_on(thread, 1)?
    {
        return Err("sysinfo::mark: the thread never ran on CPU 1");
    }
    if system_info(query) != Err(SyscallError::InvalidState as i64)
    {
        return Err(
            "a call of a mark query after a move to another CPU did not return InvalidState",
        );
    }
    if system_info(query).is_err()
    {
        return Err("the call of a mark query after the moved one returned no count");
    }
    Ok(())
}

/// The spin of `fair_ticks_count_a_spin`, in microseconds of `ElapsedUs`:
/// twenty ticks or more of a 1 ms tick.
const FAIR_SPIN_US: u64 = 20_000;
/// Spins `fair_ticks_count_a_spin` takes for a counted tick before it fails:
/// a host that stops the CPU for a whole spin leaves its ticks uncounted.
const FAIR_SPINS: u32 = 5;

/// `fair_ticks_count_a_spin`'s child's outcome: no outcome yet, a counted
/// tick, more ticks than the time held, no tick across every spin, or a
/// failed syscall.
const SPIN_NONE: u64 = 0;
const SPIN_COUNTED: u64 = 1;
const SPIN_OVERCOUNT: u64 = 2;
const SPIN_NO_TICK: u64 = 3;
const SPIN_SYSCALL: u64 = 4;

/// The child's outcome, and the ticks and milliseconds of its last spin.
static SPIN_OUTCOME: AtomicU64 = AtomicU64::new(SPIN_NONE);
static SPIN_TICKS: AtomicU64 = AtomicU64::new(0);
static SPIN_MS: AtomicU64 = AtomicU64::new(0);

/// The spinning child's stack; one child runs on it at a time, and it has
/// exited when the test returns.
static mut STACK_FAIR_SPIN: ChildStack = ChildStack::ZERO;

/// `system_info(FairTicks)` counts the ticks that find a fair thread
/// running: a child at the default fair level, pinned to CPU 0, that spins
/// for [`FAIR_SPIN_US`] between two calls reads at least one tick, and no
/// more than the ticks of the time between its calls, one per millisecond
/// and one for the tick that can fall at either end. The harness itself runs
/// at a strict-priority level, whose ticks the fair clock does not count, so
/// a child spins.
///
/// Defect caught: a query that reads a clock the fair ticks do not advance
/// (always zero), or one that counts the ticks of every CPU, or of a unit
/// finer than the tick, which reads more ticks than the time between the two
/// calls holds.
pub fn fair_ticks_count_a_spin(ctx: &TestContext) -> TestResult
{
    SPIN_OUTCOME.store(SPIN_NONE, Ordering::Release);
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "sysinfo::fair_ticks: create_notification failed")?;
    let mut child =
        crate::spawn::new_child(ctx).map_err(|_| "sysinfo::fair_ticks: spawn::new_child failed")?;
    let child_sig = cap_copy(sig, child.cs, RIGHTS_NTF_NOTIFY)
        .map_err(|_| "sysinfo::fair_ticks: cap_copy of the notification failed")?;
    // SAFETY: `STACK_FAIR_SPIN` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_FAIR_SPIN)) };
    // SAFETY: the stack is `STACK_FAIR_SPIN`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        crate::spawn::configure_and_start_pinned(&child, fair_spin_child, stack_top, child_sig, 0)
    }
    .map_err(|_| "sysinfo::fair_ticks: configure_and_start_pinned failed")?;
    let bits = notification_wait(sig);
    child
        .delete_thread()
        .map_err(|_| "sysinfo::fair_ticks: cap_delete of the child failed")?;
    cap_delete(sig).map_err(|_| "sysinfo::fair_ticks: cap_delete of the notification failed")?;
    child
        .delete_cspace()
        .map_err(|_| "sysinfo::fair_ticks: cap_delete of the child's CSpace failed")?;
    bits.map_err(|_| "sysinfo::fair_ticks: notification_wait failed")?;
    let (ticks, spun_ms) = (
        SPIN_TICKS.load(Ordering::Acquire),
        SPIN_MS.load(Ordering::Acquire),
    );
    match SPIN_OUTCOME.load(Ordering::Acquire)
    {
        SPIN_COUNTED => Ok(()),
        SPIN_OVERCOUNT =>
        {
            crate::log_args(format_args!(
                "sysinfo::fair_ticks ticks={ticks} spun_ms={spun_ms}"
            ));
            Err("FairTicks counted more ticks than the time between two calls holds")
        }
        SPIN_NO_TICK => Err("FairTicks counted no tick across spins of a fair thread"),
        _ => Err("sysinfo::fair_ticks: a syscall of the spinning child failed"),
    }
}

/// `fair_ticks_count_a_spin`'s child, pinned to CPU 0: spins until a spin
/// counts a tick or [`FAIR_SPINS`] have counted none, records the outcome,
/// and posts `sig`.
extern "C" fn fair_spin_child(sig: u64) -> !
{
    let outcome = fair_spins().unwrap_or(SPIN_SYSCALL);
    SPIN_OUTCOME.store(outcome, Ordering::Release);
    notification_send(sig, 1).ok();
    thread_exit()
}

/// The spins of [`fair_spin_child`]: the outcome, or `None` when a syscall
/// failed.
fn fair_spins() -> Option<u64>
{
    let elapsed = || system_info(SystemInfoType::ElapsedUs as u64).ok();
    for spin in 1..=FAIR_SPINS
    {
        let before = elapsed()?;
        let _ = fair_ticks();
        while elapsed()?.wrapping_sub(before) < FAIR_SPIN_US
        {
            core::hint::spin_loop();
        }
        let ticks = fair_ticks().ok()?;
        let spun_ms = elapsed()?.wrapping_sub(before) / 1000;
        SPIN_TICKS.store(ticks, Ordering::Release);
        SPIN_MS.store(spun_ms, Ordering::Release);
        if ticks > spun_ms.saturating_add(1)
        {
            return Some(SPIN_OVERCOUNT);
        }
        if ticks != 0
        {
            if spin > 1
            {
                crate::log_u64("fair_ticks: tick counted after spins=", u64::from(spin));
            }
            return Some(SPIN_COUNTED);
        }
    }
    Some(SPIN_NO_TICK)
}

/// `system_info(LateTicks)` answers only across two calls of one thread on
/// one CPU, as `IdleHalts` does: a new thread's first call, and a call after
/// the thread's previous call ran on another CPU, return `InvalidState` and
/// set the thread's cursor on the CPU, and the next call there (`system_info`
/// asks for `LATE_TICKS_NEXT`) answers.
///
/// Defect caught: a Thread retype that leaves a cursor naming CPU 0, as zeroed
/// memory or a dead thread's TCB would (the new thread would read records from
/// before it existed), or a cursor not tied to its CPU (a moved thread would
/// read another CPU's ring at its old position).
pub fn late_ticks_mark_per_thread_and_cpu(ctx: &TestContext) -> TestResult
{
    mark_per_thread_and_cpu(ctx, SystemInfoType::LateTicks)
}

/// Records `late_ticks_words` reads before it stops looking for the end:
/// one more than the ring holds.
const LATE_TICKS_DRAIN: u32 = 33;

/// The words of `system_info(LateTicks)` on the cursor's CPU:
/// `LATE_TICKS_NEXT` reaches 0 once the records written since the cursor was
/// set are read, `LATE_TICKS_SPAN` after that 0 is `InvalidState`, a word
/// past `LATE_TICKS_LOST` is `InvalidArgument`, and `LATE_TICKS_LOST`
/// answers. Every record read on the way is a tick period (1 ms) or more late,
/// with a host part no larger than its lateness.
///
/// Defect caught: a span answered for no record (a reader would take a stale
/// slot for a late tick), a word past the last accepted, and a record the
/// kernel wrote with a host part past its lateness or under a period late.
pub fn late_ticks_words(ctx: &TestContext) -> TestResult
{
    let outcome = if run_on(ctx.thread_cap, 0)?
    {
        late_ticks_words_on_cpu()
    }
    else
    {
        Err("sysinfo::late_ticks: the thread never ran on CPU 0")
    };
    let _ = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    outcome
}

/// `late_ticks_words` on the CPU the calling thread is pinned to.
fn late_ticks_words_on_cpu() -> TestResult
{
    // The first call sets the cursor on this CPU, unless an earlier call of
    // this thread here did; its value is not read.
    let _ = late_ticks(LATE_TICKS_NEXT);
    for _ in 0..LATE_TICKS_DRAIN
    {
        match late_ticks(LATE_TICKS_NEXT)
        {
            Ok(0) => break,
            Ok(_) => check_late_tick_span()?,
            Err(_) => return Err("system_info(LateTicks) NEXT failed on the cursor's CPU"),
        }
    }
    if late_ticks(LATE_TICKS_SPAN) != Err(SyscallError::InvalidState as i64)
    {
        return Err("system_info(LateTicks) SPAN answered with no current record");
    }
    if late_ticks(LATE_TICKS_LOST + 1) != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("system_info(LateTicks) accepted a word past LATE_TICKS_LOST");
    }
    if late_ticks(u64::MAX) != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("system_info(LateTicks) accepted word u64::MAX");
    }
    if late_ticks(LATE_TICKS_LOST).is_err()
    {
        return Err("system_info(LateTicks) LOST failed on the cursor's CPU");
    }
    Ok(())
}

/// The lateness and host part of the record `LATE_TICKS_NEXT` last returned.
fn late_tick_span() -> Result<(u64, u64), &'static str>
{
    let span = late_ticks(LATE_TICKS_SPAN)
        .map_err(|_| "system_info(LateTicks) SPAN failed right after NEXT returned a record")?;
    Ok((span >> 32, span & u64::from(u32::MAX)))
}

/// The tick period, in microseconds: the kernel's 1 ms tick.
const TICK_PERIOD_US: u64 = 1000;

/// Check the record `LATE_TICKS_NEXT` last returned: a period or more late,
/// with a host part no larger than its lateness.
fn check_late_tick_span() -> TestResult
{
    let (late, host) = late_tick_span()?;
    if late < TICK_PERIOD_US
    {
        return Err("system_info(LateTicks) returned a record less than a tick period late");
    }
    if host > late
    {
        return Err("system_info(LateTicks) returned a host part larger than the lateness");
    }
    Ok(())
}

/// Event-queue creations `late_ticks_masked_delay_is_the_guests` makes before
/// it fails.
const MASKED_DELAY_TRIES: u32 = 8;

/// `SYS_CAP_CREATE_EVENT_Q` at its largest capacity zeroes a 16 MiB ring, and
/// initialises its observer pool, with interrupts masked in one syscall, so
/// the tick due during the call is taken only once the call returns to user
/// mode: in user mode at the PC the return resumed at, which proves no user
/// instruction ran, or in the kernel on the way out. Either way the kernel
/// counts none of the tick's lateness as the host's. The test, pinned to CPU
/// 0, brackets each creation with `ElapsedUs` and reads the records written
/// since: a record due inside a bracket with a host part of 0 passes it.
///
/// A record inside a bracket with a host part is not a failure: a host that
/// held the vCPU in the bracket's user-mode instructions, before the
/// `ecall`/`syscall`, makes one. The test fails when none of
/// `MASKED_DELAY_TRIES` creations shows a guest record, and logs each
/// bracket's length, so a creation fast enough to end before a tick fell due
/// late (a period past its deadline) is told from a misclassified one. The
/// case needs a syscall that holds interrupts masked for over a tick period,
/// and the creation is the one the kernel has: a creation that opened an
/// interrupt window would take the tick on time, record nothing, and fail
/// the case until it is given another such syscall.
///
/// Defect caught: a kernel-mode delay counted as the host's, as a return to
/// user mode that does not store its resume PC would make it (the tick at that
/// PC would read as a user instruction retired after the return,
/// core/kernel/docs/scheduler.md § Late Ticks), which would let a test excuse
/// a delay the kernel caused.
pub fn late_ticks_masked_delay_is_the_guests(ctx: &TestContext) -> TestResult
{
    let outcome = if run_on(ctx.thread_cap, 0)?
    {
        masked_delay_on_cpu(ctx)
    }
    else
    {
        Err("sysinfo::late_ticks: the thread never ran on CPU 0")
    };
    let _ = thread_set_affinity(ctx.thread_cap, AFFINITY_ANY);
    outcome
}

/// `late_ticks_masked_delay_is_the_guests` on the CPU the calling thread is
/// pinned to.
fn masked_delay_on_cpu(ctx: &TestContext) -> TestResult
{
    let elapsed = || {
        system_info(SystemInfoType::ElapsedUs as u64)
            .map_err(|_| "sysinfo::late_ticks: system_info(ElapsedUs) failed")
    };
    // Set the cursor here, then read past every record written before.
    let _ = late_ticks(LATE_TICKS_NEXT);
    while late_ticks(LATE_TICKS_NEXT).is_ok_and(|due| due != 0)
    {}
    let mut observers = syscall_abi::EVENT_QUEUE_MAX_CAPACITY;
    for attempt in 1..=MASKED_DELAY_TRIES
    {
        let before = elapsed()?;
        let created = event_queue_create_observed(
            ctx.memory_base,
            syscall_abi::EVENT_QUEUE_MAX_CAPACITY,
            observers,
        );
        let after = elapsed()?;
        match created
        {
            Ok(queue) =>
            {
                cap_delete(queue)
                    .map_err(|_| "sysinfo::late_ticks: cap_delete of the queue failed")?;
            }
            Err(e) if e == SyscallError::OutOfMemory as i64 && observers != 0 =>
            {
                observers /= 2;
                continue;
            }
            Err(_) => return Err("sysinfo::late_ticks: event_queue_create_observed failed"),
        }
        crate::log_args(format_args!(
            "late_ticks: masked event-queue creation lasted {} us",
            after.saturating_sub(before)
        ));
        let mut guest = false;
        for _ in 0..LATE_TICKS_DRAIN
        {
            let due = late_ticks(LATE_TICKS_NEXT)
                .map_err(|_| "system_info(LateTicks) NEXT failed on the cursor's CPU")?;
            if due == 0
            {
                break;
            }
            check_late_tick_span()?;
            let (_, host) = late_tick_span()?;
            if (before..=after).contains(&due) && host == 0
            {
                guest = true;
            }
        }
        if guest
        {
            if attempt > 1
            {
                crate::log_u64(
                    "late_ticks: guest record after creations=",
                    u64::from(attempt),
                );
            }
            return Ok(());
        }
    }
    Err("system_info(LateTicks) recorded no masked event-queue creation as the guest's")
}

/// The kernel synchronised instruction fetch for ktest's own image before
/// ktest ran (Phase 9 maps init's segments, which the bootloader and the PIE
/// rebase wrote through data stores; docs/memory-model.md § Instruction-Fetch
/// Coherence). ktest's entry reads the count before it maps anything, so a
/// boot that skips the Phase-9 sync reads zero; under QEMU the missing sync
/// would not otherwise fail. A failed read at the entry is reported as such,
/// not as a boot without the sync.
pub fn boot_image_synchronised(_ctx: &TestContext) -> TestResult
{
    match crate::BOOT_ICACHE_SYNCS.load(core::sync::atomic::Ordering::Relaxed)
    {
        crate::BOOT_ICACHE_SYNCS_UNREAD =>
        {
            Err("sysinfo::boot_image_synchronised: system_info failed at ktest's entry")
        }
        0 => Err("sysinfo::boot_image_synchronised: no instruction-fetch sync before ktest ran"),
        _ => Ok(()),
    }
}
