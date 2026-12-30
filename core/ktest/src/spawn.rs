// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/spawn.rs

//! Child-thread spawn helper.
//!
//! It also installs the machine-code stubs (`crate::arch::code_stub`) a test
//! runs a thread of a fresh address space from ([`install_stub`]).
//!
//! Most ktest scenarios spawn a child thread in a fresh `CSpace`, copy one
//! or two caps into that `CSpace`, then configure-and-start the thread. The
//! `cap_create_cspace + cap_create_thread + thread_configure + thread_start`
//! plumbing is mechanical and identical across most of those sites. This module
//! wraps it so each test reads as scenario, not boilerplate.
//!
//! Use [`new_child`] to mint the (`CSpace`, Thread) pair, do any `cap_copy`
//! calls into `child.cs`, then call [`configure_and_start`] (or
//! [`configure_and_start_pinned`] for an affinity-bound child) to launch.
//!
//! # Child arguments
//!
//! A child entry receives one `u64` register argument. A capability handle
//! fills a whole `u64` (a 32-bit slot index plus the slot's generation above
//! it, see `syscall_abi::cap_handle_encode`), so the word carries at most one
//! handle, passed as is. A child that needs more than one value receives the
//! address of an entry in a per-test [`ArgBlock`] instead, and decodes it
//! with [`child_args`]. Packing a handle into fewer bits truncates its
//! generation and aliases a recycled slot.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use syscall::{
    cap_create_cspace, cap_create_thread, thread_configure, thread_set_affinity, thread_start,
};

use crate::TestContext;

/// Static argument entries handed to child entries by address.
///
/// Each test that needs one declares its own block (as it does for
/// `ChildStack`), sized to the number of children it runs concurrently,
/// fills an entry with [`publish`](Self::publish) before starting that child,
/// and the child reads it back with [`child_args`]. The block lives in the
/// test's own image, and every ktest child runs in the test's address space,
/// so the address is valid in the child. The write is ordered before the
/// child's first instruction by the start syscall's scheduler locks.
pub struct ArgBlock<T, const N: usize>(UnsafeCell<[T; N]>);

// SAFETY: entries are written only through `publish`, whose contract makes
// each write exclusive with any child reading that entry; `T: Send` because
// the child receives the value on another thread.
unsafe impl<T: Send, const N: usize> Sync for ArgBlock<T, N> {}

impl<T: Copy, const N: usize> ArgBlock<T, N>
{
    /// A block with every entry set to `init`.
    pub const fn new(init: T) -> Self
    {
        Self(UnsafeCell::new([init; N]))
    }

    /// Store `value` in entry `index` and return its address, the value to
    /// pass as the child's argument.
    ///
    /// # Safety
    ///
    /// `index < N`, and no child may be reading entry `index`: publish
    /// before the start, and reuse an entry only after its previous child
    /// has exited.
    pub unsafe fn publish(&self, index: usize, value: T) -> u64
    {
        debug_assert!(index < N, "ArgBlock::publish: index out of range");
        // SAFETY: index < N per the caller contract, so the entry lies inside
        // the block's array.
        let entry = unsafe { self.0.get().cast::<T>().add(index) };
        // SAFETY: `entry` is entry `index` of the array, which no child reads
        // per the caller contract, so the write is exclusive.
        unsafe { entry.write(value) };
        entry as u64
    }
}

/// Decode a child argument published with [`ArgBlock::publish`].
///
/// # Safety
///
/// `arg` must be the value returned by `publish` on an `ArgBlock<T, _>`,
/// and the parent must not have rewritten that entry since.
pub unsafe fn child_args<T: Copy>(arg: u64) -> T
{
    // SAFETY: caller contract; the entry outlives the child (static).
    unsafe { *(arg as *const T) }
}

/// Child-thread handle returned by [`new_child`]; owns the child's Thread
/// and `CSpace` caps and reaps the child when dropped.
///
/// Dropping the guard deletes whichever of `th` and `cs` it still holds,
/// `th` first. Either delete stops a still-live child: the last Thread cap's
/// delete tears the thread down, and the `CSpace`'s teardown stops every
/// thread bound to it (`core/kernel/docs/scheduling-internals.md` § Thread
/// Registry). So a test that returns early, on any path, leaves no child of
/// its own running on the `ChildStack` or `IpcPage` a later test reuses. A
/// copy of either cap the test made elsewhere keeps its object alive, and the
/// test deletes that copy itself.
///
/// A test that deletes a cap before the guard goes calls
/// [`delete_thread`](Self::delete_thread) or
/// [`delete_cspace`](Self::delete_cspace), or drops the guard, rather than
/// `cap_delete` on the field: each clears its field once the cap is gone (the
/// delete took it, or was refused with `InvalidCapability` because the handle
/// names no cap), so a handle is deleted once, and the drop never deletes a
/// stale handle a recycled slot's wrapped generation would alias to another
/// cap. Every other refusal leaves the cap in place
/// (`core/kernel/docs/syscalls.md` § `SYS_CAP_DELETE`), so the field keeps it
/// and the drop tries the delete again. A zero field holds nothing:
/// [`EMPTY`](Self::EMPTY) fills a guard array before its children exist, and
/// a thread bound to ktest's own `CSpace` is guarded with `cs: 0`.
pub struct SpawnedChild
{
    pub th: u64,
    pub cs: u64,
}

impl SpawnedChild
{
    /// A guard holding no cap.
    pub const EMPTY: SpawnedChild = SpawnedChild { th: 0, cs: 0 };

    /// Delete the Thread cap now, clearing the field once the cap is gone
    /// (the delete succeeded, or the handle names no cap); a refusal that
    /// leaves the cap keeps it for the drop. `Ok` at once when the guard holds
    /// none.
    ///
    /// # Errors
    ///
    /// The `cap_delete` error code.
    pub fn delete_thread(&mut self) -> Result<(), i64>
    {
        delete_held(&mut self.th)
    }

    /// Delete the `CSpace` cap now, clearing the field once the cap is gone
    /// (the delete succeeded, or the handle names no cap); a refusal that
    /// leaves the cap keeps it for the drop. `Ok` at once when the guard holds
    /// none.
    ///
    /// # Errors
    ///
    /// The `cap_delete` error code.
    pub fn delete_cspace(&mut self) -> Result<(), i64>
    {
        delete_held(&mut self.cs)
    }
}

/// Delete the cap `handle` holds, clearing it once the cap is gone: the delete
/// succeeded, or was refused with `InvalidCapability` because the handle names
/// no cap. Every other refusal leaves the cap in place, so the handle is kept.
/// A zero handle holds none.
fn delete_held(handle: &mut u64) -> Result<(), i64>
{
    if *handle == 0
    {
        return Ok(());
    }
    let deleted = syscall::cap_delete(*handle);
    if deleted.is_ok() || deleted == Err(syscall_abi::SyscallError::InvalidCapability as i64)
    {
        *handle = 0;
    }
    deleted
}

impl Drop for SpawnedChild
{
    fn drop(&mut self)
    {
        // Best-effort: a guard has no caller to report to, and a refused
        // delete leaves nothing more it could do.
        let _ = self.delete_thread();
        let _ = self.delete_cspace();
    }
}

/// Mint a new (`CSpace`, Thread) pair both bound to the test's address
/// space. The thread is created at the floor priority (`PRIORITY_MIN`) with no
/// IPC buffer, and is not configured or started yet — the caller performs any
/// required `cap_copy` into `child.cs` first. A child that sends or receives
/// more than the register form of a message takes a buffer
/// ([`new_child_with_buffer`]); one that runs at a specific level uses
/// [`new_child_at`].
pub fn new_child(ctx: &TestContext) -> Result<SpawnedChild, &'static str>
{
    new_child_at(ctx, 0, 0, 0)
}

/// [`new_child`] for a thread whose IPC buffer page is at `ipc_buffer`, as
/// [`crate::IpcPage::addr`] gives it.
pub fn new_child_with_buffer(
    ctx: &TestContext,
    ipc_buffer: u64,
) -> Result<SpawnedChild, &'static str>
{
    new_child_at(ctx, 0, 0, ipc_buffer)
}

/// Like [`new_child`] but creates the thread at `priority` under
/// `sched_cap`'s band and with its IPC buffer page at `ipc_buffer`, 0 for none
/// (the rules of the three are in `core/kernel/docs/syscalls.md`
/// § `SYS_CAP_CREATE_THREAD`).
pub fn new_child_at(
    ctx: &TestContext,
    sched_cap: u64,
    priority: u8,
    ipc_buffer: u64,
) -> Result<SpawnedChild, &'static str>
{
    // cap_create_cspace(memory, pages=4) — 3 pool
    // pages back 3 × `CSPACE_SLOTS_PER_PAGE` − 1 usable slots (slot 0 is
    // reserved), ample for tests that copy a few caps into the child.
    // Tests needing a specific pool shape (e.g. the exhaustion fixtures in
    // unit/ipc.rs seed a single pool page) bypass this helper and call
    // cap_create_cspace directly.
    let cs = cap_create_cspace(ctx.memory_base, 4)
        .map_err(|_| "spawn::new_child: cap_create_cspace failed")?;
    let th = cap_create_thread(
        ctx.memory_base,
        ctx.aspace_cap,
        cs,
        sched_cap,
        priority,
        ipc_buffer,
    )
    .map_err(|_| "spawn::new_child: cap_create_thread failed")?;
    Ok(SpawnedChild { th, cs })
}

/// Configure `child` to enter `entry(arg)` on `stack_top` and start it.
///
/// `entry` is an `extern "C" fn(u64) -> !`, whose address is the entry point
/// passed to `thread_configure`: the kernel enters a thread with its argument
/// in the platform C convention's first argument register, so the entry must
/// use that convention, not the unspecified Rust ABI.
///
/// # Errors
///
/// - `thread_configure` refused the thread, entry, or stack.
/// - `thread_start` refused the thread.
///
/// # Safety
/// `stack_top` must top a stack (a `ChildStack`, as `ChildStack::top` gives
/// it) that no other live thread uses and none will until this child exits:
/// every ktest child runs in ktest's own address space, so this is the
/// contract of `syscall::thread_configure` (the entry ABI holds by `entry`'s
/// type).
pub unsafe fn configure_and_start(
    child: &SpawnedChild,
    entry: extern "C" fn(u64) -> !,
    stack_top: u64,
    arg: u64,
) -> Result<(), &'static str>
{
    // SAFETY: the caller's contract is this function's.
    unsafe { configure_and_start_thread(child.th, entry, stack_top, arg) }
}

/// [`configure_and_start`] for a thread that is not held by a [`SpawnedChild`]:
/// one of a set the caller creates in a shared `CSpace` and reaps itself on
/// every path.
///
/// # Errors
///
/// - `thread_configure` refused the thread, entry, or stack.
/// - `thread_start` refused the thread.
///
/// # Safety
/// The contract of [`configure_and_start`].
pub unsafe fn configure_and_start_thread(
    th: u64,
    entry: extern "C" fn(u64) -> !,
    stack_top: u64,
    arg: u64,
) -> Result<(), &'static str>
{
    // SAFETY: `entry` is an `extern "C" fn(u64) -> !` and the caller's
    // contract dedicates `stack_top`'s stack to this thread.
    unsafe { thread_configure(th, entry as *const () as u64, stack_top, arg) }
        .map_err(|_| "spawn::configure_and_start: thread_configure failed")?;
    thread_start(th).map_err(|_| "spawn::configure_and_start: thread_start failed")?;
    Ok(())
}

/// Like [`configure_and_start`] but pins the child to `cpu` via
/// `thread_set_affinity` before starting it.
///
/// # Errors
///
/// - `thread_configure` refused the thread, entry, or stack.
/// - `thread_set_affinity` refused `cpu`.
/// - `thread_start` refused the thread.
///
/// # Safety
/// The contract of [`configure_and_start`].
pub unsafe fn configure_and_start_pinned(
    child: &SpawnedChild,
    entry: extern "C" fn(u64) -> !,
    stack_top: u64,
    arg: u64,
    cpu: u32,
) -> Result<(), &'static str>
{
    // SAFETY: `entry` is an `extern "C" fn(u64) -> !` and the caller's
    // contract dedicates `stack_top`'s stack to this child.
    unsafe { thread_configure(child.th, entry as *const () as u64, stack_top, arg) }
        .map_err(|_| "spawn::configure_and_start_pinned: thread_configure failed")?;
    thread_set_affinity(child.th, cpu)
        .map_err(|_| "spawn::configure_and_start_pinned: thread_set_affinity failed")?;
    thread_start(child.th).map_err(|_| "spawn::configure_and_start_pinned: thread_start failed")?;
    Ok(())
}

/// The little-endian 8-byte register word at byte offset `at` of the register
/// file `regs` (as `thread_read_regs` returns it).
///
/// # Errors
///
/// A fixed message when `regs` ends before `at + 8`.
pub fn reg_word(regs: &[u8], at: usize) -> Result<u64, &'static str>
{
    at.checked_add(8)
        .and_then(|end| regs.get(at..end))
        .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
        .map(u64::from_le_bytes)
        .ok_or("register offset past the register file")
}

/// Store `value` as the little-endian 8-byte register word at byte offset `at`
/// of the register file `regs`.
///
/// # Errors
///
/// A fixed message when `regs` ends before `at + 8`.
pub fn set_reg_word(regs: &mut [u8], at: usize, value: u64) -> Result<(), &'static str>
{
    let bytes = at
        .checked_add(8)
        .and_then(|end| regs.get_mut(at..end))
        .ok_or("register offset past the register file")?;
    bytes.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// Point the register file `regs`, read from a fault-blocked
/// child, at the `extern "C"` entry at `entry`: the instruction pointer
/// becomes `entry` and the stack pointer moves down, on the child's own stack,
/// to the alignment the entry ABI expects (`arch::entry_stack_pointer`). A
/// child resumed with the frame then runs `entry` as if called, with the
/// frame's other registers as its arguments.
///
/// A buffer shorter than the full register file (`arch::TRAP_FRAME_BYTES`)
/// that still holds both registers is accepted.
///
/// # Errors
///
/// A fixed message, with `regs` unchanged, when `regs` ends before
/// `max(SP_OFFSET, IP_OFFSET) + 8` bytes, the end of the last register it
/// touches.
pub fn redirect_to_entry(regs: &mut [u8], entry: u64) -> Result<(), &'static str>
{
    let sp = reg_word(regs, crate::arch::SP_OFFSET)?;
    redirect_to_entry_at(regs, entry, sp)
}

/// [`redirect_to_entry`] onto the top of the child's stack: the stack
/// pointer becomes `stack_top` (as [`crate::ChildStack::top`] gives it),
/// aligned for the entry ABI, instead of moving down from where the child
/// stopped. A cell that redirects one child round after round uses it. Each
/// redirect enters an entry that never returns, so the frames the child
/// stopped in are dead, and starting the entry at the top keeps the child's
/// stack one call chain deep whatever the round count. Continuing from the
/// stopped stack pointer instead adds a chain each round; once the rounds'
/// chains pass the `ChildStack`'s size, the child overflows into the stack's
/// guard and faults.
///
/// # Errors
///
/// As [`redirect_to_entry`], with `regs` unchanged, when `regs` is too short.
pub fn redirect_to_entry_at(regs: &mut [u8], entry: u64, stack_top: u64)
-> Result<(), &'static str>
{
    use crate::arch::{IP_OFFSET, SP_OFFSET, entry_stack_pointer};
    // Both reads first, so a short buffer is refused before either write.
    reg_word(regs, SP_OFFSET)?;
    reg_word(regs, IP_OFFSET)?;
    set_reg_word(regs, SP_OFFSET, entry_stack_pointer(stack_top))?;
    set_reg_word(regs, IP_OFFSET, entry)
}

/// One `cap_info(CAP_INFO_THREAD_STATE)` on `thread`, decoded into its
/// `(state, exit_reason)` pair: the `THREAD_STATE_*` code from the high word
/// and the retained exit reason from the low word, read together under one
/// scheduler-lock snapshot so the pair is coherent.
///
/// `cap_info` checks no right, so the only refusal is a handle that does
/// not name a live Thread cap in the caller's `CSpace`: an empty or stale
/// slot, or a cap of another type.
fn thread_state(thread: u64) -> Result<(u32, u64), &'static str>
{
    let packed = syscall::cap_info(thread, syscall_abi::CAP_INFO_THREAD_STATE)
        .map_err(|_| "spawn::thread_state: cap_info(THREAD_STATE) failed")?;
    let state = (packed >> 32) as u32;
    Ok((state, packed & 0xFFFF_FFFF))
}

/// One-shot probe: whether `thread` reports `Exited` in its
/// `CAP_INFO_THREAD_STATE`. One syscall; a test that must also read the exit
/// reason uses [`wait_until_exited`], which does not re-query.
///
/// # Errors
///
/// `cap_info` refused `thread`: the handle names no live Thread cap in the
/// caller's `CSpace` (an empty or stale slot, or a cap of another type).
/// `cap_info` checks no right, so any Thread cap suffices.
pub fn is_exited(thread: u64) -> Result<bool, &'static str>
{
    let (state, _) = thread_state(thread)?;
    Ok(state == syscall_abi::THREAD_STATE_EXITED)
}

/// Poll `thread` at 1 ms intervals until it reports `Exited`; returns its
/// retained exit reason, the low word of the same `CAP_INFO_THREAD_STATE`
/// snapshot that reported the state, so the exit path makes one syscall.
///
/// # Errors
///
/// - `cap_info` refused `thread`: the handle names no live Thread cap in
///   the caller's `CSpace` (an empty or stale slot, or a cap of another
///   type). `cap_info` checks no right, so any Thread cap suffices.
/// - `thread` was not `Exited` after `max_polls` polls (about `max_polls`
///   ms, one `thread_sleep(1)` between polls); the bound a test relies on to
///   fail instead of hang when its child never dies.
pub fn wait_until_exited(thread: u64, max_polls: u32) -> Result<u64, &'static str>
{
    let mut polls = 0u32;
    loop
    {
        let (state, reason) = thread_state(thread)?;
        if state == syscall_abi::THREAD_STATE_EXITED
        {
            return Ok(reason);
        }
        polls = polls.saturating_add(1);
        if polls >= max_polls
        {
            return Err("spawn::wait_until_exited: thread never reached Exited");
        }
        syscall::thread_sleep(1).ok();
    }
}

/// Poll `thread`'s registers at 1 ms intervals until they read as those of a
/// thread blocked in the syscall numbered `nr`.
///
/// # Errors
///
/// - The registers cannot be read for another reason than that `thread` is not
///   blocked.
/// - `thread` was not blocked in the syscall after `max_polls` polls.
pub fn wait_until_in_syscall(thread: u64, nr: u64, max_polls: u32) -> crate::TestResult
{
    for _ in 0..max_polls
    {
        if is_in_syscall(thread, nr)?
        {
            return Ok(());
        }
        syscall::thread_sleep(1).ok();
    }
    Err("spawn::wait_until_in_syscall: thread never blocked in the syscall")
}

/// Whether `thread`'s registers read as those of a thread blocked in the syscall
/// numbered `nr`. A thread that was woken is not blocked, whether or not it has
/// run since.
///
/// # Errors
///
/// The registers cannot be read for another reason than that `thread` is not
/// blocked.
pub fn is_in_syscall(thread: u64, nr: u64) -> Result<bool, &'static str>
{
    let mut word = [0u8; 8];
    match syscall::thread_read_regs(thread, crate::arch::SYSCALL_NR_OFFSET as u64, &mut word)
    {
        Ok(read) =>
        {
            Ok(read.held == syscall_abi::THREAD_REGS_SYSCALL && u64::from_le_bytes(word) == nr)
        }
        Err(e) if e == syscall_abi::SyscallError::InvalidState as i64 => Ok(false),
        Err(_) => Err("spawn::is_in_syscall: the registers cannot be read"),
    }
}

/// Poll `memory`'s `MEMORY_AVAILABLE` at 1 ms intervals until it returns to
/// `baseline` — for objects whose free is deferred off-CPU (a thread that
/// destroyed its own `CSpace` or `AddressSpace`). Fails after `max_polls`.
pub fn wait_memory_baseline(memory: u64, baseline: u64, max_polls: u32)
-> Result<(), &'static str>
{
    let mut polls = 0u32;
    loop
    {
        let now = syscall::cap_info(memory, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
            .map_err(|_| "spawn::wait_memory_baseline: cap_info(MEMORY_AVAILABLE) failed")?;
        if now == baseline
        {
            return Ok(());
        }
        polls = polls.saturating_add(1);
        if polls >= max_polls
        {
            return Err("spawn::wait_memory_baseline: memory did not return to baseline");
        }
        syscall::thread_sleep(1).ok();
    }
}

/// The stack the [`PeerWatch`] watcher runs on; one watch runs at a time.
static mut PEER_WATCH_STACK: crate::ChildStack = crate::ChildStack::ZERO;

/// Whether a [`PeerWatch`] holds [`PEER_WATCH_STACK`] and [`PEER_WATCH_ARGS`]:
/// set by its `start`, cleared once its watcher is gone.
static PEER_WATCH_BUSY: AtomicBool = AtomicBool::new(false);

/// The watcher's arguments, both handles of ktest's own `CSpace`: the queue
/// it waits on and the cap it deletes.
#[derive(Clone, Copy)]
struct PeerWatchArgs
{
    queue: u64,
    cap: u64,
}

/// The [`PeerWatch`] watcher's argument entry.
static PEER_WATCH_ARGS: ArgBlock<PeerWatchArgs, 1> =
    ArgBlock::new(PeerWatchArgs { queue: 0, cap: 0 });

/// The [`PeerWatch`] watcher: wait for one entry on the queue, the peer's
/// death or the watch's own post, delete the cap, and exit.
extern "C" fn peer_watch_entry(arg: u64) -> !
{
    // SAFETY: `arg` is entry 0 of `PEER_WATCH_ARGS`, published by
    // `PeerWatch::start` before this watcher started; `PEER_WATCH_BUSY` keeps
    // it unwritten until this watcher is gone.
    let args: PeerWatchArgs = unsafe { child_args(arg) };
    // An error that ends the wait early deletes the cap too: the watched
    // receive then fails at once, which its caller reports, rather than wait.
    let _ = syscall::event_recv(args.queue);
    let _ = syscall::cap_delete(args.cap);
    syscall::thread_exit()
}

/// A watch on a peer thread that deletes a cap of ktest's own `CSpace` when
/// the peer dies: the bound on a receive with no timeout whose only sender is
/// the peer.
///
/// A harness that serves a child from such a receive (one whose timeout would
/// arm and cancel a timer on every round trip it times) would wait for good
/// on a child that dies before its last call. The watch's watcher, a thread of
/// ktest's own `CSpace` and address space, blocks on an event queue the peer's
/// death is bound to (`SYS_CAP_BIND_DEATH`), and at the post deletes
/// the cap: given the endpoint's only Receive-right cap, its delete ends the
/// receive parked on it with `NoReceiver` (docs/ipc-design.md § Endpoints).
/// The peer dies only after its last call has returned, so a peer that makes
/// every call has had each one served before the cap goes.
///
/// From a successful [`start`](Self::start) the watch owns the cap: the
/// watcher deletes it at the peer's death or at the post that
/// [`finish`](Self::finish) or the drop makes, whichever comes first, and the
/// caller deletes it no more. One watch runs at a time, on one static stack:
/// a `start` while another watch lives is refused.
pub struct PeerWatch
{
    queue: u64,
    thread: u64,
    cap: u64,
    /// Whether the watcher was started, so that ending the watch must wake
    /// it and wait for its exit.
    started: bool,
    /// Whether this watch holds `PEER_WATCH_BUSY`.
    busy: bool,
    /// Whether the watch deletes the cap itself, its watcher having missed
    /// the bound on its exit and been deleted, wherever it stopped.
    cap_owed: bool,
}

impl PeerWatch
{
    /// Bind `peer`'s death (a Thread cap with Control rights) to a new queue,
    /// and start the watcher of `cap` on it, pinned to `cpu` when given.
    /// Call it before the peer starts, so that every death of the peer is
    /// seen; a bind onto a peer that has already exited posts at once.
    ///
    /// # Errors
    ///
    /// A watch is already running, or a step of the setup failed. On an
    /// error the caller still owns `cap`.
    pub fn start(
        ctx: &TestContext,
        peer: u64,
        cap: u64,
        cpu: Option<u32>,
    ) -> Result<Self, &'static str>
    {
        if PEER_WATCH_BUSY.swap(true, Ordering::Acquire)
        {
            return Err("spawn::PeerWatch: a watch is already running");
        }
        let mut watch = Self {
            queue: 0,
            thread: 0,
            cap,
            started: false,
            busy: true,
            cap_owed: false,
        };
        // Two entries: the death's and the post that ends the watch.
        watch.queue = syscall::event_queue_create_observed(ctx.memory_base, 2, 1)
            .map_err(|_| "spawn::PeerWatch: create the queue failed")?;
        syscall::cap_bind_death(peer, watch.queue, 0)
            .map_err(|_| "spawn::PeerWatch: bind the peer's death failed")?;
        watch.thread = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "spawn::PeerWatch: create the watcher failed")?;
        // SAFETY: this watch holds `PEER_WATCH_BUSY`, so no watcher reads the
        // entry, and this one has not started.
        let arg = unsafe {
            PEER_WATCH_ARGS.publish(
                0,
                PeerWatchArgs {
                    queue: watch.queue,
                    cap,
                },
            )
        };
        // SAFETY: `PEER_WATCH_STACK` is a static stack, reached only through
        // `addr_of!`.
        let stack = unsafe { crate::ChildStack::top(core::ptr::addr_of!(PEER_WATCH_STACK)) };
        // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI,
        // and `PEER_WATCH_STACK` is this watcher's own: `PEER_WATCH_BUSY` keeps
        // every other watcher off it, and is cleared only once this one is gone.
        unsafe {
            thread_configure(
                watch.thread,
                peer_watch_entry as *const () as u64,
                stack,
                arg,
            )
        }
        .map_err(|_| "spawn::PeerWatch: configure the watcher failed")?;
        if let Some(cpu) = cpu
        {
            thread_set_affinity(watch.thread, cpu)
                .map_err(|_| "spawn::PeerWatch: pin the watcher failed")?;
        }
        thread_start(watch.thread).map_err(|_| "spawn::PeerWatch: start the watcher failed")?;
        watch.started = true;
        Ok(watch)
    }

    /// End the watch: wake the watcher if the peer still lives, wait until it
    /// has exited, the cap deleted, and delete it and the queue.
    ///
    /// # Errors
    ///
    /// The watcher did not exit within the bound; the watch then deletes the
    /// watcher, which ends it, and the cap itself.
    pub fn finish(mut self) -> Result<(), &'static str>
    {
        self.stop()
    }

    /// [`finish`](Self::finish)'s work, which the drop repeats for whatever
    /// a refused delete left.
    fn stop(&mut self) -> Result<(), &'static str>
    {
        let mut outcome = Ok(());
        if self.started
        {
            self.started = false;
            // A refused post leaves the queue holding the death's entry, which
            // wakes the watcher as well.
            let _ = syscall::event_post(self.queue, 0);
            if wait_until_exited(self.thread, crate::scaled_polls(PEER_WATCH_EXIT_POLLS)).is_err()
            {
                outcome = Err("spawn::PeerWatch: the watcher did not exit");
                self.cap_owed = true;
            }
        }
        // The delete ends a watcher still running, wherever it stopped.
        let _ = delete_held(&mut self.thread);
        if self.cap_owed && self.thread == 0
        {
            self.cap_owed = false;
            // A watcher ended before its delete leaves the cap; one ended
            // after it leaves a handle whose slot is empty or holds a cap of a
            // later generation, either of which the delete refuses.
            let _ = syscall::cap_delete(self.cap);
        }
        let _ = delete_held(&mut self.queue);
        if self.busy && self.thread == 0
        {
            self.busy = false;
            PEER_WATCH_BUSY.store(false, Ordering::Release);
        }
        outcome
    }
}

impl Drop for PeerWatch
{
    fn drop(&mut self)
    {
        // Best-effort: a guard has no caller to report to.
        let _ = self.stop();
    }
}

/// Polls, scaled by [`crate::scaled_polls`], that [`PeerWatch::finish`]
/// waits for the woken watcher to exit.
const PEER_WATCH_EXIT_POLLS: u32 = 2000;

/// Scratch VA in ktest's own address space through which
/// [`install_stub`] writes a stub (crate docs § Scratch VAs).
const STUB_SCRATCH_VA: u64 = 0x3E_6100_0000;

/// Write the machine-code stub `code` into a fresh frame-pool page and map it
/// executable at `va` in `aspace`: an address space the test created, or
/// ktest's own when `va` is a scratch VA (crate docs § Scratch VAs) other than
/// [`STUB_SCRATCH_VA`]. Returns the frame's Memory cap, which the caller frees
/// to the pool once the mapping is gone: `aspace` deleted, or `va` unmapped
/// from ktest's own.
///
/// The page is written through a temporary writable mapping in ktest's own
/// address space and unmapped before the executable mapping is made (W^X).
/// The executable `mem_map` synchronises instruction fetch with the write
/// (docs/memory-model.md § Instruction-Fetch Coherence), and the stub's
/// callers then run it. Under QEMU a missing synchronisation does not fail,
/// so the `SYS_SYSTEM_INFO(InstructionCacheSyncs)` count must rise across
/// the map: the check that the path was taken.
pub fn install_stub(
    ctx: &TestContext,
    aspace: u64,
    va: u64,
    code: &[u8],
) -> Result<u64, &'static str>
{
    if u64::try_from(code.len()).map_or(true, |len| len > syscall_abi::PAGE_SIZE)
    {
        return Err("spawn::install_stub: stub larger than a page");
    }
    let frame =
        crate::frame_pool::alloc().ok_or("spawn::install_stub: frame_pool::alloc returned None")?;
    // SAFETY: `STUB_SCRATCH_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    if unsafe {
        syscall::mem_map(
            frame,
            ctx.aspace_cap,
            STUB_SCRATCH_VA,
            0,
            1,
            syscall::MAP_WRITABLE,
        )
    }
    .is_err()
    {
        // SAFETY: `frame` came from `alloc` above and the failed map left it
        // mapped nowhere.
        unsafe { crate::frame_pool::free(frame) };
        return Err("spawn::install_stub: scratch mem_map failed");
    }
    for (i, b) in code.iter().enumerate()
    {
        // SAFETY: i is below the stub's length, which the check above keeps
        // within a page, so the byte lies in STUB_SCRATCH_VA..+PAGE.
        let dst = unsafe { (STUB_SCRATCH_VA as *mut u8).add(i) };
        // SAFETY: STUB_SCRATCH_VA..+PAGE is mapped writable just above, and
        // `dst` is a byte of it.
        unsafe { dst.write_volatile(*b) };
    }
    // SAFETY: `STUB_SCRATCH_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    if unsafe { syscall::mem_unmap(ctx.aspace_cap, STUB_SCRATCH_VA, 1) }.is_err()
    {
        // The frame is still mapped at STUB_SCRATCH_VA, and `free` requires
        // it unmapped, so it stays allocated rather than re-enter the pool.
        return Err("spawn::install_stub: scratch mem_unmap failed");
    }
    let syncs =
        || syscall::system_info(syscall_abi::SystemInfoType::InstructionCacheSyncs as u64).ok();
    let before = syncs();
    // SAFETY: `aspace` is not ktest's own, or `va` is one of its scratch VAs
    // (the caller's contract above), so the mapping touches nothing ktest
    // runs on.
    if unsafe { syscall::mem_map(frame, aspace, va, 0, 1, syscall::MAP_EXECUTABLE) }.is_err()
    {
        // SAFETY: `frame` came from `alloc` above; the scratch mapping is
        // gone and the failed map left it mapped nowhere.
        unsafe { crate::frame_pool::free(frame) };
        return Err("spawn::install_stub: executable mem_map failed");
    }
    // The frame stays mapped in `aspace` on this failure, so it is not freed;
    // the caller's teardown of `aspace` unmaps it.
    match (before, syncs())
    {
        (Some(b), Some(a)) if a > b => Ok(frame),
        _ => Err("spawn::install_stub: the executable map did not sync instruction fetch"),
    }
}
