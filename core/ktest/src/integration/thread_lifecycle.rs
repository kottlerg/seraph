// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/thread_lifecycle.rs

//! Integration: full thread lifecycle end-to-end.
//!
//! Exercises the complete thread management lifecycle as a single coherent
//! scenario:
//!
//!   1. Create thread (`cap_create_thread`, `cap_create_cspace`)
//!   2. Set affinity to CPU 0 (`thread_set_affinity`)
//!   3. Configure entry, stack, arg (`thread_configure`) and start
//!      (`thread_start`) → child signals readiness (0x1)
//!   4. Read register state (`thread_read_regs`) while the child is blocked in
//!      `notification_wait` → verify IP non-zero
//!   5. Suspend it by an upcall, which cancels the wait, and receive the upcall
//!   6. Redirect IP via `write_regs` (`thread_write_regs`) → `phase2_entry`
//!   7. Reply to the upcall → child sends 0x2 to confirm redirection
//!
//! The intent is to validate that each step leaves the thread in the correct
//! state for the next step — not to test each syscall in isolation (that is
//! the job of `core/ktest/src/unit/thread.rs`).

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_delete, notification_send, notification_wait,
    thread_exit, thread_read_regs, thread_set_affinity, thread_write_regs,
};

use crate::arch::IP_OFFSET;
use crate::spawn::{ArgBlock, child_args};
use crate::upcall::Suspender;
use crate::{ChildStack, TestContext, TestResult};

const RIGHTS_NOTIFY: u64 = syscall_abi::RIGHTS_NTF_NOTIFY;
const RIGHTS_WAIT: u64 = syscall_abi::RIGHTS_NTF_WAIT;

/// Register-file buffer size; holds the arch `TrapFrame`
/// (`crate::arch::TRAP_FRAME_BYTES`) on every architecture, as the guard
/// below checks.
const BUF: usize = 512;
const _: () = assert!(BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// 1 ms polls the cell waits, at most, for the child to block. Applied through
/// `crate::scaled_polls`.
const BLOCK_POLLS: u32 = 2000;

static mut CHILD_STACK: ChildStack = ChildStack::ZERO;

/// Cap slot for `phase2_entry` (see `PHASE2_SIG` in `core/ktest/src/unit/thread.rs`
/// for the rationale).
static PHASE2_SIG: AtomicU64 = AtomicU64::new(0);

/// The blocker's arguments (handles in its own `CSpace`), handed to
/// `blocker_entry` by address.
#[derive(Clone, Copy)]
struct BlockerArgs
{
    ready: u64,
    block: u64,
}

static BLOCKER_ARGS: ArgBlock<BlockerArgs, 1> = ArgBlock::new(BlockerArgs { ready: 0, block: 0 });

pub fn run(ctx: &TestContext) -> TestResult
{
    // Two distinct notifications — child→parent readiness and child blocking
    // primitive — so the child cannot self-deliver its own readiness send
    // before the parent has registered as the waiter (race observed on SMP).
    let ready = cap_create_notification(ctx.memory_base)
        .map_err(|_| "integration::thread_lifecycle: cap_create_notification (ready) failed")?;
    let block = cap_create_notification(ctx.memory_base)
        .map_err(|_| "integration::thread_lifecycle: cap_create_notification (block) failed")?;
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "integration::thread_lifecycle: spawn::new_child failed")?;
    // Dropped after the child's thread, at the end of the cell.
    let suspender = Suspender::new(ctx, child.th)?;
    let child_ready = cap_copy(ready, child.cs, RIGHTS_NOTIFY)
        .map_err(|_| "integration::thread_lifecycle: cap_copy (ready→child) failed")?;
    let child_block = cap_copy(block, child.cs, RIGHTS_WAIT)
        .map_err(|_| "integration::thread_lifecycle: cap_copy (block→child) failed")?;

    // SAFETY: `CHILD_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(CHILD_STACK)) };
    // SAFETY: the single blocker has not been started yet.
    let blocker_arg = unsafe {
        BLOCKER_ARGS.publish(
            0,
            BlockerArgs {
                ready: child_ready,
                block: child_block,
            },
        )
    };

    // ── Step 2: Set affinity of the created thread. ───────────────────────────
    thread_set_affinity(child.th, 0)
        .map_err(|_| "integration::thread_lifecycle: thread_set_affinity failed")?;

    // ── Step 3: Start — child signals readiness. ──────────────────────────────
    // SAFETY: the stack is `CHILD_STACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(&child, blocker_entry, stack_top, blocker_arg) }
        .map_err(|_| "integration::thread_lifecycle: configure_and_start failed")?;
    let ready_bits = notification_wait(ready)
        .map_err(|_| "integration::thread_lifecycle: notification_wait (readiness) failed")?;
    if ready_bits != 0x1
    {
        return Err("integration::thread_lifecycle: child sent wrong readiness bits");
    }

    // ── Step 4: Read registers — verify IP is non-zero. ───────────────────────
    crate::spawn::wait_until_in_syscall(
        child.th,
        syscall_abi::SYS_NOTIFICATION_WAIT,
        crate::scaled_polls(BLOCK_POLLS),
    )
    .map_err(|_| "integration::thread_lifecycle: the child never blocked in its wait")?;
    let mut reg_buf = [0u8; BUF];
    thread_read_regs(child.th, 0, &mut reg_buf)
        .map_err(|_| "integration::thread_lifecycle: thread_read_regs failed")?;

    let ip = u64::from_le_bytes(
        reg_buf[IP_OFFSET..IP_OFFSET + 8]
            .try_into()
            .unwrap_or([0u8; 8]),
    );
    if ip == 0
    {
        return Err("integration::thread_lifecycle: rip/sepc of the blocked child is zero");
    }

    // ── Step 5: Suspend the child by an upcall. ───────────────────────────────
    suspender.suspend(child.th)?;
    suspender.receive()?;
    thread_read_regs(child.th, 0, &mut reg_buf)
        .map_err(|_| "integration::thread_lifecycle: thread_read_regs (suspended) failed")?;

    // ── Step 6: Redirect IP to phase2_entry. ──────────────────────────────────
    // phase2_entry will send 0x2 through the same `child_ready` cap parent
    // is now about to wait on.
    PHASE2_SIG.store(child_ready, Ordering::Release);
    let phase2_ptr = phase2_entry as *const () as u64;
    crate::spawn::redirect_to_entry(&mut reg_buf[..], phase2_ptr)?;
    // SAFETY: the frame was read from this child, so its stack pointer lies on
    // the child's own `ChildStack`; `redirect_to_entry` pointed it at `phase2_entry`,
    // an `extern "C"` entry that never returns and needs nothing of the
    // abandoned frame, with the stack pointer moved down to the entry ABI's
    // alignment on that same stack, so the child resumes on code and a stack
    // it owns.
    unsafe { thread_write_regs(child.th, &reg_buf) }
        .map_err(|_| "integration::thread_lifecycle: thread_write_regs failed")?;

    // ── Step 7: Resume — child lands in phase2_entry and sends 0x2. ──────────
    suspender.resume()?;
    let phase2_bits = notification_wait(ready)
        .map_err(|_| "integration::thread_lifecycle: notification_wait (phase2) failed")?;
    if phase2_bits != 0x2
    {
        return Err("integration::thread_lifecycle: phase2_entry did not send 0x2");
    }

    child.delete_thread().ok();
    cap_delete(ready).ok();
    cap_delete(block).ok();
    child.delete_cspace().ok();
    Ok(())
}

/// `arg`: address of the blocker's [`BlockerArgs`].
extern "C" fn blocker_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `run` published for this child.
    let BlockerArgs {
        ready: ready_slot,
        block: block_slot,
    } = unsafe { child_args(arg) };
    notification_send(ready_slot, 0x1).ok();
    notification_wait(block_slot).ok();
    loop
    {
        core::hint::spin_loop();
    }
}

extern "C" fn phase2_entry(_arg: u64) -> !
{
    let sig = PHASE2_SIG.load(Ordering::Acquire);
    notification_send(sig, 0x2).ok();
    thread_exit()
}
