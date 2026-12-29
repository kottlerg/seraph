// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/vstart.rs

//! riscv64 Tier 1: a thread's vector state survives a switch with `vstart`
//! not 0, and reaches no other thread (core/kernel/docs/scheduler.md § What
//! Gets Saved and Restored).
//!
//! `vstart` is the index of the first element a vector instruction handles, the
//! whole-register loads and stores included, and every vector instruction leaves
//! it 0. User code can write it. A save or a load that starts with it at N
//! therefore skips the first N bytes of its first register group, `v0` to `v7`,
//! and moves the later groups whole. The cases set it to the last byte of that
//! group, the largest index there is, so that a transfer that honours it moves
//! one byte of the group.
//!
//! [`saved_whole`] checks the save, and that a thread whose registers are kept
//! resumes with its `vstart`. [`not_inherited`] checks the load of the next
//! thread. x86-64 has no counterpart: `XSAVE` and `XRSTOR` take no start
//! position from the state they move.
//!
//! The probes run in separate asm blocks with syscalls between them: this
//! binary is soft-float, so no compiled code touches the vector state.

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, notification_send, notification_wait,
    system_info, thread_exit, thread_read_regs, thread_set_affinity,
};
use syscall_abi::{
    EXT_REGS_RISCV64_V0_OFFSET, EXT_REGS_RISCV64_VSTART_OFFSET, RIGHTS_NTF_NOTIFY, RIGHTS_NTF_WAIT,
    SYS_NOTIFICATION_WAIT, SystemInfoType,
};

use crate::arch::TRAP_FRAME_BYTES;
use crate::spawn::{self, SpawnedChild};
use crate::{ChildStack, TestContext, TestResult};

/// Poll bound: at ~1 ms per `thread_sleep(1)`, ~2 s for a child to block or
/// exit, applied through [`crate::scaled_polls`].
const MAX_POLLS: u32 = 2000;

/// The byte the thread with `vstart` set holds in every byte of its registers.
const BYTE_A: u8 = 0xA5;
/// The byte the thread that runs after it holds.
const BYTE_B: u8 = 0x5A;

/// A value no child has written.
const NOT_REACHED: u64 = u64::MAX;

static mut STACK_A: ChildStack = ChildStack::ZERO;
static mut STACK_B: ChildStack = ChildStack::ZERO;

/// A child's handles, in its own `CSpace`, of its [`Pair`]'s notifications.
struct Handles
{
    to_a: AtomicU64,
    to_b: AtomicU64,
}

impl Handles
{
    const fn new() -> Self
    {
        Self {
            to_a: AtomicU64::new(0),
            to_b: AtomicU64::new(0),
        }
    }
}

static HANDLES_A: Handles = Handles::new();
static HANDLES_B: Handles = Handles::new();

/// `vstart` as the child of [`saved_whole`] resumed with it.
static RESUMED_VSTART: AtomicU64 = AtomicU64::new(NOT_REACHED);
/// Bytes of its vector registers that did not hold [`BYTE_A`] then.
static RESUMED_MISMATCHES: AtomicU64 = AtomicU64::new(NOT_REACHED);
/// Bytes of thread B's vector registers that did not hold [`BYTE_B`] in each
/// round of [`not_inherited`].
static B_MISMATCHES: [AtomicU64; 2] = [const { AtomicU64::new(NOT_REACHED) }; 2];

// ── Probes ───────────────────────────────────────────────────────────────────

/// Write `byte` into every byte of `v0`..`v31`, leaving `e8`, `m8` and `vstart` 0.
fn fill(byte: u8)
{
    // SAFETY: the asm writes only the vector registers, vl and vtype, which no
    // compiled code of this soft-float binary uses, and one scratch register.
    // `.option arch` enables V for these instructions only.
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +v",
            "vsetvli {t}, zero, e8, m8, ta, ma",
            "vmv.v.x v0, {b}",
            "vmv.v.x v8, {b}",
            "vmv.v.x v16, {b}",
            "vmv.v.x v24, {b}",
            ".option pop",
            t = out(reg) _,
            b = in(reg) u64::from(byte),
            options(nomem, nostack),
        );
    }
}

/// The number of bytes of `v0`..`v31` that do not hold `byte`. Overwrites the
/// registers and leaves `vstart` 0.
fn mismatched_bytes(byte: u8) -> u64
{
    let count: u64;
    // SAFETY: as for [`fill`]. Each compare writes its mask over the lowest
    // register of the group it read, an overlap the V specification allows.
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +v",
            "vsetvli {t}, zero, e8, m8, ta, ma",
            "vmsne.vx v0, v0, {b}",
            "vcpop.m {n}, v0",
            "vmsne.vx v8, v8, {b}",
            "vcpop.m {t}, v8",
            "add {n}, {n}, {t}",
            "vmsne.vx v16, v16, {b}",
            "vcpop.m {t}, v16",
            "add {n}, {n}, {t}",
            "vmsne.vx v24, v24, {b}",
            "vcpop.m {t}, v24",
            "add {n}, {n}, {t}",
            ".option pop",
            t = out(reg) _,
            n = out(reg) count,
            b = in(reg) u64::from(byte),
            options(nomem, nostack),
        );
    }
    count
}

/// The index of the last byte of `v0`..`v7` for a register of `vlenb` bytes.
const fn last_byte(vlenb: u64) -> u64
{
    vlenb.saturating_mul(8).saturating_sub(1)
}

/// Set `vstart` to [`last_byte`] of this hart's `vlenb`.
fn set_vstart()
{
    let vlenb: u64;
    // SAFETY: reads a CSR into a register.
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +v",
            "csrr {0}, vlenb",
            ".option pop",
            out(reg) vlenb,
            options(nomem, nostack),
        );
    }
    // SAFETY: writes vstart, which no compiled code of this soft-float binary
    // depends on.
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +v",
            "csrw vstart, {0}",
            ".option pop",
            in(reg) last_byte(vlenb),
            options(nomem, nostack),
        );
    }
}

/// Read `vstart`.
fn read_vstart() -> u64
{
    let vstart: u64;
    // SAFETY: reads a CSR into a register.
    unsafe {
        core::arch::asm!(
            ".option push",
            ".option arch, +v",
            "csrr {0}, vstart",
            ".option pop",
            out(reg) vstart,
            options(nomem, nostack),
        );
    }
    vstart
}

// ── Harness ──────────────────────────────────────────────────────────────────

/// Run `body` with the harness pinned to CPU 0 and the CPU its children are to
/// run on: CPU 1, where no other user thread runs, so that only the children
/// load its registers; or CPU 0 on a machine of one CPU, where the harness
/// takes turns with them and the cases pass without reaching each switch they
/// are for.
fn with_quiet_cpu(ctx: &TestContext, body: impl FnOnce(u32) -> TestResult) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "vstart: system_info(CpuCount) failed")?;
    // The affinity-recheck branch of `schedule()` moves the yielding thread.
    thread_set_affinity(ctx.thread_cap, 0)
        .map_err(|_| "vstart: thread_set_affinity(self, 0) failed")?;
    let result = syscall::thread_yield()
        .map_err(|_| "vstart: thread_yield failed")
        .and_then(|()| body(u32::from(cpus > 1)));
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "vstart: restoring the harness's affinity failed");
    result.and(restore)
}

/// The two threads of a case and the notification each waits on. Only
/// [`not_inherited`] starts B.
struct Pair
{
    a: SpawnedChild,
    b: SpawnedChild,
    to_a: u64,
    to_b: u64,
}

impl Pair
{
    fn new(ctx: &TestContext) -> Result<Self, &'static str>
    {
        let notification = || {
            cap_create_notification(ctx.memory_base)
                .map_err(|_| "vstart: cap_create_notification failed")
        };
        Ok(Self {
            to_a: notification()?,
            to_b: notification()?,
            a: spawn::new_child(ctx)?,
            b: spawn::new_child(ctx)?,
        })
    }

    /// Copy both notifications into the `CSpace` of `child`, one of the pair,
    /// publish the copies in `handles`, and start it at `entry` on `cpu`.
    ///
    /// # Safety
    /// `stack_top` is the top of a stack on which no other live thread runs.
    unsafe fn start(
        &self,
        child: &SpawnedChild,
        handles: &Handles,
        entry: extern "C" fn(u64) -> !,
        stack_top: u64,
        cpu: u32,
    ) -> TestResult
    {
        for (n, handle) in [(self.to_a, &handles.to_a), (self.to_b, &handles.to_b)]
        {
            let copy = cap_copy(n, child.cs, RIGHTS_NTF_NOTIFY | RIGHTS_NTF_WAIT)
                .map_err(|_| "vstart: cap_copy of a notification failed")?;
            handle.store(copy, Ordering::Release);
        }
        // SAFETY: the caller's contract.
        unsafe { spawn::configure_and_start_pinned(child, entry, stack_top, 0, cpu) }
    }

    fn delete(mut self) -> TestResult
    {
        self.a
            .delete_thread()
            .and(self.b.delete_thread())
            .and(self.a.delete_cspace())
            .and(self.b.delete_cspace())
            .and(cap_delete(self.to_a))
            .and(cap_delete(self.to_b))
            .map_err(|_| "vstart: teardown failed")
    }
}

// ── The save ─────────────────────────────────────────────────────────────────

/// The child of [`saved_whole`]: fill the registers, set `vstart`, block, and
/// publish what it resumed with.
extern "C" fn blocked_entry(_arg: u64) -> !
{
    let resume = HANDLES_A.to_a.load(Ordering::Acquire);
    fill(BYTE_A);
    set_vstart();
    let _ = notification_wait(resume);
    RESUMED_VSTART.store(read_vstart(), Ordering::Release);
    RESUMED_MISMATCHES.store(mismatched_bytes(BYTE_A), Ordering::Release);
    thread_exit();
}

/// A thread that blocks with `vstart` at the last byte of `v0`..`v7` has every
/// byte of its registers and its `vstart` in its save area, which the register
/// image shows, and resumes with both. On two CPUs or more no other user
/// thread runs on its CPU while it is blocked, so its registers are kept and
/// not loaded at its return.
pub fn saved_whole(ctx: &TestContext) -> TestResult
{
    RESUMED_VSTART.store(NOT_REACHED, Ordering::Relaxed);
    RESUMED_MISMATCHES.store(NOT_REACHED, Ordering::Relaxed);
    with_quiet_cpu(ctx, |cpu| {
        let pair = Pair::new(ctx)?;
        let result = saved_whole_body(&pair, cpu);
        let released = pair.delete();
        result.and(released)
    })
}

fn saved_whole_body(pair: &Pair, cpu: u32) -> TestResult
{
    let polls = crate::scaled_polls(MAX_POLLS);
    // SAFETY: `STACK_A` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_A)) };
    // SAFETY: only this thread runs on `STACK_A`: each case deletes its
    // threads before it returns.
    unsafe { pair.start(&pair.a, &HANDLES_A, blocked_entry, stack_top, cpu) }?;
    spawn::wait_until_in_syscall(pair.a.th, SYS_NOTIFICATION_WAIT, polls)?;
    let vstart = image_holds_all(pair.a.th)?;
    notification_send(pair.to_a, 1).map_err(|_| "vstart: notification_send failed")?;
    spawn::wait_until_exited(pair.a.th, polls)?;

    let resumed = RESUMED_VSTART.load(Ordering::Acquire);
    if resumed != vstart
    {
        crate::log_u64("fpu::vstart_saved_whole resumed vstart=", resumed);
        return Err("fpu::vstart_saved_whole: the thread resumed with another vstart");
    }
    let mismatches = RESUMED_MISMATCHES.load(Ordering::Acquire);
    if mismatches != 0
    {
        crate::log_u64("fpu::vstart_saved_whole resumed mismatches=", mismatches);
        return Err("fpu::vstart_saved_whole: the thread resumed with other register bytes");
    }
    Ok(())
}

/// Check that the register image of the blocked thread `th` holds [`BYTE_A`]
/// in every byte of `v0`..`v31` and the `vstart` [`set_vstart`] set, which it
/// returns.
fn image_holds_all(th: u64) -> Result<u64, &'static str>
{
    let word = |offset: u64| -> Result<(u64, u64), &'static str> {
        let mut bytes = [0u8; 8];
        let read = thread_read_regs(th, TRAP_FRAME_BYTES.saturating_add(offset), &mut bytes)
            .map_err(|_| "fpu::vstart_saved_whole: a read of the register image was refused")?;
        Ok((u64::from_le_bytes(bytes), read.size))
    };
    let v0 = EXT_REGS_RISCV64_V0_OFFSET as u64;
    let (vstart, size) = word(EXT_REGS_RISCV64_VSTART_OFFSET as u64)?;
    let file_bytes = size.saturating_sub(TRAP_FRAME_BYTES).saturating_sub(v0);
    if vstart != last_byte(file_bytes / 32)
    {
        crate::log_u64("fpu::vstart_saved_whole saved vstart=", vstart);
        return Err("fpu::vstart_saved_whole: the save area holds another vstart");
    }
    for at in (0..file_bytes).step_by(8)
    {
        let (got, _) = word(v0.saturating_add(at))?;
        if got != u64::from_le_bytes([BYTE_A; 8])
        {
            crate::log_u64("fpu::vstart_saved_whole byte offset from v0=", at);
            crate::log_u64("fpu::vstart_saved_whole got=", got);
            return Err("fpu::vstart_saved_whole: the save skipped bytes of the vector registers");
        }
    }
    Ok(vstart)
}

// ── The load ─────────────────────────────────────────────────────────────────

/// Thread A of [`not_inherited`]: once B has filled its registers, leave the
/// CPU to it twice with `vstart` set, first after writing the vector state
/// (`VS` Dirty: the switch saves it), then having only been given it back (`VS`
/// Clean: the switch saves nothing, and `vstart` stays as the load set it).
extern "C" fn setter_entry(_arg: u64) -> !
{
    let to_a = HANDLES_A.to_a.load(Ordering::Acquire);
    let to_b = HANDLES_A.to_b.load(Ordering::Acquire);
    let _ = notification_wait(to_a);
    fill(BYTE_A);
    set_vstart();
    for _ in &B_MISMATCHES
    {
        let _ = notification_send(to_b, 1);
        let _ = notification_wait(to_a);
    }
    thread_exit();
}

/// Thread B of [`not_inherited`]: fill the registers, let A run, and count the
/// bytes that changed, twice.
extern "C" fn victim_entry(_arg: u64) -> !
{
    let to_a = HANDLES_B.to_a.load(Ordering::Acquire);
    let to_b = HANDLES_B.to_b.load(Ordering::Acquire);
    for mismatches in &B_MISMATCHES
    {
        fill(BYTE_B);
        let _ = notification_send(to_a, 1);
        let _ = notification_wait(to_b);
        mismatches.store(mismatched_bytes(BYTE_B), Ordering::Release);
    }
    let _ = notification_send(to_a, 1);
    thread_exit();
}

/// A thread that leaves the CPU with `vstart` set changes no byte of the
/// registers the next thread is given, whether its own switch-out saved its
/// state or not.
pub fn not_inherited(ctx: &TestContext) -> TestResult
{
    for mismatches in &B_MISMATCHES
    {
        mismatches.store(NOT_REACHED, Ordering::Relaxed);
    }
    with_quiet_cpu(ctx, |cpu| {
        let pair = Pair::new(ctx)?;
        let result = not_inherited_body(&pair, cpu);
        let released = pair.delete();
        result.and(released)
    })
}

fn not_inherited_body(pair: &Pair, cpu: u32) -> TestResult
{
    // SAFETY: `STACK_A` is a static stack, reached only through `addr_of!`.
    let stack_a = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_A)) };
    // SAFETY: `STACK_B` is a static stack, reached only through `addr_of!`.
    let stack_b = unsafe { ChildStack::top(core::ptr::addr_of!(STACK_B)) };
    // SAFETY: only this thread runs on `STACK_A`: each case deletes its
    // threads before it returns.
    unsafe { pair.start(&pair.a, &HANDLES_A, setter_entry, stack_a, cpu) }?;
    // SAFETY: as for A, on `STACK_B`.
    unsafe { pair.start(&pair.b, &HANDLES_B, victim_entry, stack_b, cpu) }?;
    let polls = crate::scaled_polls(MAX_POLLS);
    spawn::wait_until_exited(pair.b.th, polls)?;
    spawn::wait_until_exited(pair.a.th, polls)?;

    let [saved, unsaved] = &B_MISMATCHES;
    let (saved, unsaved) = (
        saved.load(Ordering::Acquire),
        unsaved.load(Ordering::Acquire),
    );
    if (saved, unsaved) != (0, 0)
    {
        crate::log_u64("fpu::vstart_not_inherited after a saving switch=", saved);
        crate::log_u64("fpu::vstart_not_inherited after a clean switch=", unsaved);
        return Err("fpu::vstart_not_inherited: a thread was given another's register bytes");
    }
    Ok(())
}
