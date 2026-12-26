// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/thread.rs

//! Thread lifecycle syscall handlers.
//!
//! # Adding new thread syscalls
//! 1. Add a `pub fn sys_thread_*` here.
//! 2. Add the syscall constant import to `core/kernel/src/syscall/mod.rs`.
//! 3. Add a dispatch arm to `core/kernel/src/syscall/mod.rs`.
//! 4. Add a userspace wrapper to `shared/syscall/src/lib.rs`.

#![cfg_attr(
    not(test),
    expect(
        clippy::cast_possible_truncation,
        reason = "the u64→usize casts of trap-frame byte counts are lossless (Seraph is 64-bit \
                  only). Value args with a range contract (CPU IDs, run limits) \
                  are narrowed with `try_from` and rejected when out of range; the casts are in \
                  the cfg(not(test)) handlers, so the lint fires outside the host test build alone"
    )
)]

#[cfg(not(test))]
use super::UserFrame;
#[cfg(not(test))]
use crate::mm::UserSpan;
#[cfg(not(test))]
use crate::mm::user_span::{Caller, Target};
#[cfg(not(test))]
use crate::uaccess::RestartableError;
// The host-test stubs keep the arch frame type in their signatures.
#[cfg(test)]
use crate::arch::current::trap_frame::TrapFrame;
use syscall::SyscallError;

/// `SYS_THREAD_START` (19): move a `Created` thread whose registers were
/// written to `Ready` and link it on the CPU `select_target_cpu` chooses.
///
/// arg0 = Thread cap index (must have CONTROL).
///
/// Returns 0 on success, including a start of a thread whose address space is
/// held, which commits it `Stopped` for the release to start
/// (core/kernel/docs/thread-lifecycle-and-sleep.md § Address-Space Hold).
///
/// # Errors
/// - `InvalidCapability`: the cap is invalid or not a Thread.
/// - `InsufficientRights`: the cap lacks CONTROL.
/// - `InvalidArgument`: the target's registers were never written
///   (`SYS_THREAD_WRITE_REGS`), or it is not `Created` when the start commits
///   (it was started, or its `CSpace` or address space was destroyed).
#[cfg(not(test))]
pub fn sys_thread_start(tf: UserFrame) -> Result<u64, SyscallError>
{
    // SAFETY: current_tcb() returns the current thread; syscall context.
    let caller_tcb = unsafe { crate::syscall::current_tcb() };
    if caller_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
    let cspace = unsafe { (*caller_tcb).cspace };
    // SAFETY: cspace is the caller's; no lock is held.
    let (_pin, target) = unsafe { control_thread(cspace, tf.arg(0)) }?;

    // The commit decides the state and the written frame under the target's
    // sched_lock, so of several concurrent starts one succeeds. A `Created`
    // thread has never run, so there is nothing to wait for; a caller is
    // running, never `Created`, so it cannot start itself.
    // SAFETY: target is a valid TCB, pinned by `_pin`; no lock is held.
    let start_seq = match unsafe { crate::sched::commit_start(target) }
    {
        crate::sched::StartCommit::Committed(seq) => seq,
        crate::sched::StartCommit::Refused => return Err(SyscallError::InvalidArgument),
        // The target's address space is held: the release starts it.
        crate::sched::StartCommit::Deferred => return Ok(0),
    };
    // Route to the CPU the affinity admits. The thread is already Ready
    // (committed above), so use enqueue_ready_thread to link it: the gated
    // enqueue_and_wake would coalesce an already-Ready thread and drop it.
    // The link is made only if this commit is still current: a hold of the
    // target's space may have stopped it since, and the hold's release then
    // links it.
    // SAFETY: target is a valid, initialized TCB, pinned by `_pin`.
    let target_cpu = unsafe { crate::sched::select_target_cpu(target) };
    // SAFETY: target is valid and pinned; Ready at `start_seq` it is neither
    // live nor linked on any CPU (it has never run); target_cpu comes from
    // select_target_cpu, so it is an initialised CPU; no run-queue lock is
    // held.
    if unsafe { crate::sched::enqueue_ready_thread(target, target_cpu, start_seq) }
        == crate::sched::ReadyLink::Exited
    {
        return Err(SyscallError::InvalidArgument);
    }
    Ok(0)
}

/// Clear a park binding whose claim the caller just won, inside the
/// `sched_lock` hold the claim ran under. For a reply or fault park the claim
/// is the `reply_tcb` CAS, which leaves the server's `reply_tcb` null, so a
/// later `dealloc_object(Thread)` of the server no longer reaches this client
/// to null its binding before the free; for a source park it is the unlink
/// from the source's queue, after which the source's teardown no longer
/// reaches the thread. Either way a binding left naming the server or the
/// source past this hold would let a second canceller, or
/// `dealloc_object(Thread)` of this thread, pass its binding re-read and touch
/// a freed server or source (core/kernel/docs/scheduling-internals.md § Lock
/// Hierarchy rule 7).
///
/// # Safety
/// `tcb` must be a valid TCB whose `sched_lock` the caller holds.
#[cfg(not(test))]
unsafe fn clear_park_binding(tcb: *mut crate::sched::thread::ThreadControlBlock)
{
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "both writes are to tcb fields its held sched_lock serialises"
    )]
    // SAFETY: caller holds tcb.sched_lock, which serializes these fields.
    unsafe {
        (*tcb).ipc_state = crate::sched::thread::IpcThreadState::None;
        (*tcb).blocked_on_object = core::ptr::null_mut();
    }
}

/// Cancel the IPC block on a thread that an object teardown is about to commit
/// `Exited`, and that is in `Blocked` state.
///
/// Unlinks the thread from the relevant IPC queue, for a source waiter only the
/// park it snapshotted (a later park on the same source is left to the caller's
/// retry; the reply and fault arms gate on a `blocked_on_object` re-read
/// instead and may cancel a later park on the same server), and, on each arm's
/// exclusive wake-claim win, stamps the park episode
/// [`PARK_DISPOSITION_INTERRUPTED`] (fault episodes get
/// `FAULT_OUTCOME_REDELIVER`), which closes the episode, and clears the
/// thread's park binding inside the claim's `sched_lock` hold, whatever state a
/// concurrent hold or teardown commits over the claimed park afterwards. A lost
/// claim means another claimant owns the episode, its deposit stands, and rule
/// 7 of core/kernel/docs/scheduling-internals.md § Lock Hierarchy names who
/// retires the binding.
///
/// [`PARK_DISPOSITION_INTERRUPTED`]: crate::sched::thread::PARK_DISPOSITION_INTERRUPTED
///
/// A source waiter's source is reached only through `ipc::lock_bound_source`,
/// which proves the source live by the binding it re-reads under the thread's
/// `sched_lock` and takes its turn on the source lock from there (a ticket
/// taken under the `sched_lock` and waited for after its release), so a
/// concurrent last-capability delete of the source cannot free it under the
/// cancel. The cancel makes one pass, whose wait for the source lock is that
/// lock's ticket queue: at most one hold of it per other CPU.
///
/// A plain sleep is cancelled through `sleep_list_remove`, and a timed IPC
/// wait's sleep-list entry is removed with its queue entry under the source
/// lock (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants).
///
/// # Safety
/// `tcb` must be a valid TCB. The caller MUST NOT hold the target's `sched_lock`
/// or any per-CPU scheduler lock: this function acquires `tcb.sched_lock` itself
/// for the binding read-and-clear, and a source's IPC lock under it for the
/// unlink (a ticket taken under the `sched_lock` and waited for only once it
/// is released, since the source IPC lock orders before the `sched_lock`; a
/// sleep-list lock nests inside either as a leaf), so it MUST NOT
/// hold any IPC source lock or sleep-list lock either. The caller MAY hold
/// `THREAD_REGISTRY_LOCK` (ordered before every lock taken here; the
/// object-teardown walk does), which keeps `tcb` from being freed meanwhile.
#[cfg(not(test))]
pub(crate) unsafe fn cancel_ipc_block(tcb: *mut crate::sched::thread::ThreadControlBlock)
{
    // SAFETY: this fn's contract is cancel_park's.
    let _ = unsafe { cancel_park(tcb, CancelMode::Exit) };
}

/// Cancel the block of `tcb` for a posted upcall (`docs/fault-handling.md` §
/// Asynchronous Upcalls), as [`cancel_ipc_block`] cancels it for a teardown,
/// and keep the wake the cancel's claim owes: returns true when this call won
/// the park's claim, with `wake_in_flight` set inside the claim's hold, and the
/// caller MUST then wake the thread (`enqueue_and_wake`), whose interrupted
/// syscall returns `Interrupted`. Nothing is cancelled, and false is returned,
/// when the thread is not `Blocked` or [`upcall_may_cancel`] refuses its park:
/// a call's (the upcall waits for the call's return), a fault or upcall
/// delivery's (the upcall waits for it to resolve), or one with no upcall
/// pending, each read under its `sched_lock` with the park's snapshot
/// (core/kernel/docs/thread-lifecycle-and-sleep.md § Upcall Cancel-and-Wake
/// Protocol).
///
/// # Safety
/// As for [`cancel_ipc_block`].
#[cfg(not(test))]
pub(crate) unsafe fn cancel_for_upcall(tcb: *mut crate::sched::thread::ThreadControlBlock) -> bool
{
    // SAFETY: this fn's contract is cancel_park's.
    let outcome = unsafe { cancel_park(tcb, CancelMode::Upcall) };
    outcome == CancelOutcome::Won
}

/// Expire the timed park the sleep-list timer popped, as [`cancel_for_upcall`]
/// cancels a park for an upcall: the park is claimed and stamped
/// [`PARK_DISPOSITION_TIMED_OUT`], its binding cleared, and `wake_in_flight`
/// set inside the claim's hold. On [`CancelOutcome::Won`] the caller (the
/// timer) MUST then wake the thread (`enqueue_and_wake`), whose syscall
/// returns what its timeout returns. With [`ExpiryLock::Tries`], the source lock is
/// tried at most [`TIMER_SOURCE_TRIES`] times (`ipc::lock_bound_source_bounded`):
/// on [`CancelOutcome::Contended`] it stayed busy and nothing was claimed, the
/// park may still be the popped one, and the caller carries the expiry to a
/// later tick (`sched::sleep_check_wakeups`). With [`ExpiryLock::Ticket`], the timer's retry
/// of the expiry carried longest, the source lock is waited for in its ticket
/// queue as a teardown waits for it (`ipc::lock_bound_source`), and the outcome is
/// never `Contended`.
///
/// `popped` and `park_seq` are the pop's snapshot of the park. Only that park
/// is claimed: for a `SYS_IPC_RECV`, `SYS_IPC_REPLY_RECV`,
/// `SYS_WAIT_SET_WAIT`, `SYS_NOTIFICATION_WAIT` or `SYS_EVENT_RECV` park,
/// while `ipc_state` and `park_seq` still equal the snapshot; for a `SYS_IPC_CALL`, while the thread is still in the call's send
/// or reply park of the same [`call_episode`], since the timeout bounds both.
/// Nothing is claimed for a thread no longer `Blocked` in that park, or in a
/// fault delivery (no fault park is timed). A lost claim leaves the episode to
/// its claimant, which removed the entry or found it popped
/// (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants).
///
/// [`PARK_DISPOSITION_TIMED_OUT`]: crate::sched::thread::PARK_DISPOSITION_TIMED_OUT
/// [`call_episode`]: crate::sched::thread::call_episode
/// [`TIMER_SOURCE_TRIES`]: crate::sched::TIMER_SOURCE_TRIES
///
/// # Safety
/// As for [`cancel_ipc_block`]; `tcb` is kept allocated by the expiry pin
/// the timer's pop took on it (`ThreadControlBlock::expiry_pins`).
#[cfg(not(test))]
pub(crate) unsafe fn cancel_for_timeout(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    popped: crate::sched::thread::IpcThreadState,
    park_seq: u32,
    lock: ExpiryLock,
) -> CancelOutcome
{
    // A call's send park can turn into its reply park between the first hold
    // and the source lock (a receive rebinds it under ep.lock), which loses
    // the send arm's unlink while the episode goes on; the second pass claims
    // the reply park. A call rebinds once, so two passes suffice. The second
    // pass claims only a reply park, which takes no source lock, so the
    // expiry reaches a source once, with TIMER_SOURCE_TRIES tries or one
    // ticket wait; any other loss means another claimant owns the episode.
    for reply_only in [false, true]
    {
        // SAFETY: this fn's contract is cancel_park's.
        match unsafe {
            cancel_park(
                tcb,
                CancelMode::Timeout {
                    popped,
                    park_seq,
                    reply_only,
                    lock,
                },
            )
        }
        {
            CancelOutcome::Lost =>
            {}
            outcome @ (CancelOutcome::Won | CancelOutcome::Contended) => return outcome,
        }
    }
    CancelOutcome::Lost
}

/// Whether the timer's expiry of the popped park (`popped`, `popped_seq`) may
/// claim `tcb`'s current park `(live, live_seq)`: no fault delivery, and
/// [`timeout_may_claim`](crate::sched::thread::timeout_may_claim).
///
/// # Safety
/// `tcb` must be a valid TCB whose `sched_lock` the caller holds.
#[cfg(not(test))]
unsafe fn timeout_may_cancel(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    (live, live_seq): (crate::sched::thread::IpcThreadState, u32),
    popped: crate::sched::thread::IpcThreadState,
    popped_seq: u32,
) -> bool
{
    // SAFETY: caller holds tcb.sched_lock, under which in_fault_delivery is
    // written.
    if unsafe { (*tcb).in_fault_delivery }
    {
        return false;
    }
    crate::sched::thread::timeout_may_claim(popped, popped_seq, live, live_seq)
}

/// How the timer's expiry of a timed park reaches the park's source lock
/// ([`cancel_for_timeout`]).
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExpiryLock
{
    /// At most [`TIMER_SOURCE_TRIES`] try-locks
    /// (`ipc::lock_bound_source_bounded`); the cancel may end
    /// [`CancelOutcome::Contended`].
    ///
    /// [`TIMER_SOURCE_TRIES`]: crate::sched::TIMER_SOURCE_TRIES
    Tries,
    /// A turn in the lock's ticket queue, waited for with the thread's
    /// `sched_lock` released, as a teardown's cancel takes it
    /// (`ipc::lock_bound_source`); the cancel never ends `Contended`.
    Ticket,
}

/// How a cancel through [`cancel_park`] ended.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CancelOutcome
{
    /// An upcall's or the timer's cancel won the park's claim and owes the
    /// thread its wake.
    Won,
    /// Nothing was claimed for a wake: the park was claimed or ended by
    /// another, refused, or cancelled by a teardown (which keeps no wake).
    Lost,
    /// The timer's cancel, with [`ExpiryLock::Tries`], found the park's source lock
    /// busy on every one of its bounded tries and claimed nothing; the park
    /// may still be the popped one.
    Contended,
}

/// Who cancels a park through [`cancel_park`].
#[cfg(not(test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum CancelMode
{
    /// An object teardown that ends the thread: the park is stamped
    /// INTERRUPTED and no wake is kept, since the thread runs no more.
    Exit,
    /// A posted upcall ([`cancel_for_upcall`]): stamped INTERRUPTED, and the
    /// wake is kept for the poster.
    Upcall,
    /// The sleep-list timer's expiry of the popped park
    /// ([`cancel_for_timeout`]): stamped `TIMED_OUT`, and the wake is kept for
    /// the timer.
    Timeout
    {
        popped: crate::sched::thread::IpcThreadState,
        park_seq: u32,
        /// Claim only a call's reply park, which takes no source lock: the
        /// second pass of [`cancel_for_timeout`].
        reply_only: bool,
        /// How the source lock is reached ([`lock_park_source`]).
        lock: ExpiryLock,
    },
}

#[cfg(not(test))]
impl CancelMode
{
    /// The disposition a won claim stamps on a non-fault park.
    fn disposition(self) -> u8
    {
        match self
        {
            Self::Timeout { .. } => crate::sched::thread::PARK_DISPOSITION_TIMED_OUT,
            Self::Exit | Self::Upcall => crate::sched::thread::PARK_DISPOSITION_INTERRUPTED,
        }
    }
}

/// Whether a posted upcall may end `tcb`'s park `ipc` now: one is pending, the
/// thread is in no fault or upcall delivery, and the park is not a call's. A
/// call, queued on the endpoint (`BlockedOnSend` outside a delivery) or
/// awaiting its reply (`BlockedOnReply`), is atomic with respect to upcalls:
/// the upcall stays pending and is delivered at the call's own return
/// (`docs/fault-handling.md` § Asynchronous Upcalls).
///
/// The one predicate decides both an upcall's cancel of a committed park
/// ([`cancel_for_upcall`], with the snapshotted `ipc_state`) and the refusal
/// of a park being committed (`sched::commit_blocked_under_local_lock`, with
/// the park it commits), so the two cannot disagree on a park.
///
/// # Safety
/// `tcb` must be a valid TCB whose `sched_lock` the caller holds.
#[cfg(not(test))]
pub(crate) unsafe fn upcall_may_cancel(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    ipc: crate::sched::thread::IpcThreadState,
) -> bool
{
    use crate::sched::thread::IpcThreadState;

    if matches!(
        ipc,
        IpcThreadState::BlockedOnSend | IpcThreadState::BlockedOnReply
    )
    {
        return false;
    }
    // SAFETY: tcb is valid and the caller holds its sched_lock, under which
    // in_fault_delivery is written.
    if unsafe { (*tcb).in_fault_delivery }
    {
        return false;
    }
    // SAFETY: tcb is valid; upcall_pending is atomic, written under the
    // sched_lock the caller holds.
    unsafe {
        (*tcb)
            .upcall_pending
            .load(core::sync::atomic::Ordering::Relaxed)
    }
}

/// Keep the wake a won cancel claim owes when the cancel is an upcall's or the
/// timer's: set `wake_in_flight` inside the claim's `sched_lock` hold, as every
/// waker's claim does, so the thread's free waits for the wake (the caller of
/// [`cancel_for_upcall`] or [`cancel_for_timeout`] makes it), and return
/// whether the claim was won for a wake.
///
/// # Safety
/// `tcb` must be a valid TCB whose `sched_lock` the caller holds, inside the
/// hold of a claim it just won.
#[cfg(not(test))]
unsafe fn keep_wake(tcb: *mut crate::sched::thread::ThreadControlBlock, mode: CancelMode) -> bool
{
    let keep = mode != CancelMode::Exit;
    if keep
    {
        // SAFETY: caller holds tcb.sched_lock inside the won claim.
        unsafe {
            (*tcb)
                .wake_in_flight
                .store(1, core::sync::atomic::Ordering::Release);
        }
    }
    keep
}

/// The cancel of [`cancel_ipc_block`], [`cancel_for_upcall`], and
/// [`cancel_for_timeout`]; returns whether an upcall's or the timer's cancel
/// won the park's claim (never [`CancelOutcome::Won`] for a teardown's), and
/// [`CancelOutcome::Contended`] when the timer's bounded source lock gave up
/// ([`lock_park_source`]).
///
/// # Safety
/// As for [`cancel_ipc_block`].
#[expect(
    clippy::too_many_lines,
    reason = "flat dispatch over every `IpcThreadState` variant; splitting adds no clarity (each \
              arm is independent and short)"
)]
#[cfg(not(test))]
unsafe fn cancel_park(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    mode: CancelMode,
) -> CancelOutcome
{
    use crate::ipc::endpoint::EndpointState;
    use crate::ipc::event_queue::EventQueueState;
    use crate::ipc::notification::NotificationState;
    use crate::ipc::wait_set::WaitSetState;
    use crate::sched::thread::IpcThreadState;

    // Snapshot (state, ipc_state, blocked_on_object, park_seq) under the
    // per-TCB sched_lock — the authoritative serializer for the Scheduling
    // field group; park_seq also names the park a source arm may claim.
    // Reading them without it would race enqueue_and_wake / commit_blocked
    // (which write these under sched_lock) and could observe a torn binding.
    // If a concurrent waker already moved the thread off Blocked, its wake
    // stands: there is nothing to cancel, so return without touching the
    // source or the episode. The source arms below re-read the binding under
    // a fresh sched_lock hold before they touch the source.
    //
    // A plain sleeper (Blocked, ipc_state None) is cancelled here, under
    // sched_lock so the park cannot change underneath: sleep_list_remove clears
    // the deadline with the entry, and a `true` return is the episode claim —
    // the deadline was still pending (listed, or committed but not yet added,
    // whose add then refuses). The timer pop clears the deadline under the same
    // lock, so a pop that won leaves the episode to its wake. Its claim deposits
    // nothing, so a cancellation stamp is the only deposit.
    //
    // An upcall's cancel also requires, in the same hold, that
    // upcall_may_cancel admits the snapshotted park: a pending upcall, no fault
    // or upcall delivery, and a park that is not a call's. A call or a fault
    // park is never cancelled for an upcall, which waits for the call's return
    // or the fault's resolution. The timer's expiry requires the park it popped (for a call,
    // the call episode it popped) and no fault delivery; it never targets a
    // plain sleeper, which the timer claims at its pop.
    let mut claimed = false;
    let mut contended = false;
    // SAFETY: tcb is a valid TCB (contract).
    let lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: lock_raw paired with the unlock_raw below; the caller holds no
    // sched_lock or scheduler lock (contract).
    let saved = unsafe { lock.lock_raw() };
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every read is of a tcb field its held sched_lock serialises"
    )]
    // SAFETY: tcb is valid (contract); ipc_state, blocked_on_object and
    // park_seq are written under the held sched_lock.
    let snap = unsafe {
        (
            (*tcb).ipc_state,
            (*tcb).blocked_on_object,
            (*tcb).park_seq.load(core::sync::atomic::Ordering::Relaxed),
        )
    };
    // SAFETY: tcb is valid (contract); state is written under the held
    // sched_lock.
    let blocked = unsafe { (*tcb).state } == crate::sched::thread::ThreadState::Blocked;
    let refused = match mode
    {
        CancelMode::Exit => false,
        CancelMode::Upcall =>
        {
            // SAFETY: tcb is valid and its sched_lock is held.
            !unsafe { upcall_may_cancel(tcb, snap.0) }
        }
        CancelMode::Timeout {
            popped,
            park_seq,
            reply_only,
            ..
        } =>
        {
            (reply_only && snap.0 != crate::sched::thread::IpcThreadState::BlockedOnReply)
                // SAFETY: tcb is valid and its sched_lock is held.
                || !unsafe { timeout_may_cancel(tcb, (snap.0, snap.2), popped, park_seq) }
        }
    };
    if blocked && !refused && snap.0 == IpcThreadState::None
    {
        // SAFETY: tcb is live, kept so by the caller (contract);
        // a sleep-list lock is a leaf, nested under the held sched_lock.
        let removed = unsafe { crate::sched::sleep_list_remove(tcb) };
        if removed
        {
            // SAFETY: tcb is valid, and the `true` return above is this
            // cancel's exclusive claim of the plain sleeper's park (its
            // `Blocked` + `ipc_state == None` snapshot under the held
            // sched_lock); this is the episode's one stamp.
            unsafe {
                crate::sched::thread::stamp_park_deposit(
                    tcb,
                    crate::sched::thread::PARK_DISPOSITION_INTERRUPTED,
                );
            }
            // SAFETY: tcb is valid and its sched_lock is held, inside the hold
            // of the claim just won.
            claimed = unsafe { keep_wake(tcb, mode) };
        }
    }
    // SAFETY: tcb is a valid TCB (contract).
    let lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: paired with the lock_raw above.
    unsafe { lock.unlock_raw(saved) };
    if !blocked || refused
    {
        return CancelOutcome::Lost;
    }
    let (ipc_state, blocked_on, park_seq) = snap;

    // Each source branch locks the source the snapshotted binding names
    // through `ipc::lock_bound_source`: it re-reads the binding under this
    // thread's sched_lock and, while it still names the snapshotted park,
    // takes a ticket on the source lock with the sched_lock held, waits for
    // it with the sched_lock released, and reads the binding again under both.
    // A binding observed under sched_lock names a source that is not yet freed
    // (that function's rustdoc gives the argument), and the source's free waits
    // out the ticket, which a plain lock taken after the snapshot's release
    // could not assume: the source's last-capability delete could claim the
    // waiter, or find it already claimed, and free the source in between.
    // Under both locks the branch unlinks this thread from
    // the source's waiter queue, racing any concurrent waker for the park
    // under that same source lock (core/kernel/docs/scheduling-internals.md
    // § Lock Hierarchy, rule 7).
    //
    // A source arm claims only the snapshotted park: a waker may have claimed
    // it since, and the thread run and parked on the same source again. Every
    // park commit advances park_seq under sched_lock, so the re-read refuses a
    // later park, which the retried commit's next pass cancels. A won claim
    // clears the binding inside the same sched_lock hold, so no later reader
    // of the binding (a second canceller, this thread's own teardown drain)
    // can pass its re-read once the source no longer queues the thread.
    match ipc_state
    {
        IpcThreadState::BlockedOnSend =>
        {
            // SAFETY: tcb is valid and no lock is held (contract).
            let held = unsafe {
                lock_park_source(tcb, (ipc_state, blocked_on, park_seq), mode, &mut contended)
            };
            if let Some(held) = held
            {
                #[expect(
                    clippy::cast_ptr_alignment,
                    reason = "blocked_on_object stores type-erased pointer; original allocation \
                              guarantees alignment"
                )]
                let ep = blocked_on.cast::<EndpointState>();
                // SAFETY: `held` holds ep.lock on the live endpoint the binding
                // names, which serialises its send queue.
                let send = unsafe { &mut (*ep).send };
                // SAFETY: `held` holds ep.lock, the queue's owning lock; tcb
                // is valid.
                let unlinked = unsafe { send.remove(tcb) };
                // Republish send-queue level after the unlink (#285-adjacent).
                // SAFETY: the endpoint the binding names is live while `held`
                // holds its lock.
                let endpoint = unsafe { &*ep };
                // SAFETY: `held` holds ep.lock.
                unsafe { endpoint.refresh_send_ready() };
                // Claim = the send-queue unlink under ep.lock (recv
                // dequeues under the same lock, so winning it makes this
                // the episode's sole depositor). A fault sender (queued
                // for delivery) whose fault this cancel claimed takes the
                // redeliver outcome, which closes the episode: only a teardown
                // cancels a fault park (none is timed, and an upcall cancels
                // none), and a torn-down thread never reads the outcome.
                // `in_fault_delivery` is read only behind
                // the won unlink, the claim that orders it after the
                // faulter's own write. A lost unlink hands the
                // episode to a racing receive's rebind chain (a
                // handler reply, or its teardown, which owns the
                // disposition; a REDELIVER stored here would overwrite a
                // handler's RESUME), the endpoint's dealloc drain, or a
                // concurrent cancel that already claimed it, or the
                // thread's own dealloc_object(Thread) unlinked it as it
                // dies; the retry pass cancels a rebound park.
                if unlinked
                {
                    // SAFETY: tcb is valid, and the won unlink is the claim
                    // that orders this read after the faulter's write.
                    if unsafe { (*tcb).in_fault_delivery }
                    {
                        // SAFETY: tcb is valid; fault_outcome is atomic, and
                        // the won unlink makes this the episode's sole
                        // depositor.
                        unsafe {
                            (*tcb).fault_outcome.store(
                                crate::ipc::fault::FAULT_OUTCOME_REDELIVER,
                                core::sync::atomic::Ordering::Release,
                            );
                        }
                        // SAFETY: tcb is valid, and the won unlink under
                        // ep.lock is this cancel's exclusive claim.
                        unsafe { crate::sched::thread::stamp_deposit_episode(tcb) };
                    }
                    else
                    {
                        // A timed call's entry ends with its episode.
                        // SAFETY: tcb is valid, its park was just claimed by
                        // the unlink under ep.lock and not yet woken; no
                        // sleep-list lock is held.
                        unsafe { crate::ipc::cancel_timed_entry(tcb) };
                        // SAFETY: tcb is valid, and the won unlink under
                        // ep.lock is this cancel's exclusive claim.
                        unsafe {
                            crate::sched::thread::stamp_park_deposit(tcb, mode.disposition());
                        }
                    }
                    // SAFETY: tcb is valid and `held` holds its sched_lock.
                    unsafe { clear_park_binding(tcb) };
                    // SAFETY: tcb is valid and `held` holds its sched_lock,
                    // inside the hold of the claim just won.
                    claimed = unsafe { keep_wake(tcb, mode) };
                }
                // SAFETY: `held` came from lock_bound_source and both its
                // locks are still held.
                unsafe { held.unlock() };
            }
        }

        IpcThreadState::BlockedOnRecv =>
        {
            // SAFETY: tcb is valid and no lock is held (contract).
            let held = unsafe {
                lock_park_source(tcb, (ipc_state, blocked_on, park_seq), mode, &mut contended)
            };
            if let Some(held) = held
            {
                #[expect(
                    clippy::cast_ptr_alignment,
                    reason = "blocked_on_object stores type-erased pointer; original allocation \
                              guarantees alignment"
                )]
                let ep = blocked_on.cast::<EndpointState>();
                // SAFETY: `held` holds ep.lock on the live endpoint the binding
                // names, which serialises its recv queue.
                let recv = unsafe { &mut (*ep).recv };
                // Claim = the receive's removal under ep.lock: the recv-queue
                // unlink, or the claim of its parked-receiver slot's record,
                // which every claimant of the receive (a call, with or without
                // the lock) also makes, so winning it makes this the episode's
                // sole depositor. A lost claim means a caller already claimed
                // the receive, whose delivery stands and the resume publishes
                // (fail-open), or the endpoint's
                // dealloc drain or a concurrent cancel already claimed the
                // park, or the thread's own dealloc_object(Thread) unlinked
                // it as it dies.
                // SAFETY: `held` holds ep.lock, the queue's owning lock; tcb
                // is valid.
                let unlinked = unsafe { recv.remove(tcb) };
                if unlinked
                {
                    // A timed receive's entry goes with the waiter.
                    // SAFETY: tcb is valid, its park was just claimed by the
                    // unlink under ep.lock and not yet woken; no sleep-list
                    // lock is held.
                    unsafe { crate::ipc::cancel_timed_entry(tcb) };
                    // SAFETY: tcb is valid, and the won unlink under ep.lock is
                    // this cancel's exclusive claim.
                    unsafe { crate::sched::thread::stamp_park_deposit(tcb, mode.disposition()) };
                    // SAFETY: tcb is valid and `held` holds its sched_lock.
                    unsafe { clear_park_binding(tcb) };
                    // SAFETY: tcb is valid and `held` holds its sched_lock,
                    // inside the hold of the claim just won.
                    claimed = unsafe { keep_wake(tcb, mode) };
                }
                // SAFETY: `held` came from lock_bound_source and both its
                // locks are still held.
                unsafe { held.unlock() };
            }
        }

        IpcThreadState::BlockedOnReply =>
        {
            // blocked_on is the server TCB. The reply_tcb CAS dereferences it under
            // this client's sched_lock, gated by a blocked_on_object re-read, per the
            // CLOSURE LEMMA (core/kernel/docs/scheduling-internals.md § Cross-CPU TCB
            // Ownership, #317).
            if !blocked_on.is_null()
            {
                #[expect(
                    clippy::cast_ptr_alignment,
                    reason = "blocked_on_object stores type-erased pointer; original allocation \
                              guarantees alignment"
                )]
                let server = blocked_on.cast::<crate::sched::thread::ThreadControlBlock>();
                // SAFETY: tcb is valid (contract).
                let lock = unsafe { &(*tcb).sched_lock };
                // SAFETY: no lock is held (contract); paired with the
                // unlock_raw below on every path.
                let saved = unsafe { lock.lock_raw() };
                // An upcall never cancels a call, and its snapshot hold
                // refused this park. The timer's expiry claims only the
                // snapshotted park, which its first hold matched to the
                // popped call.
                // SAFETY: tcb is valid; park_seq is atomic.
                let seq = unsafe { (*tcb).park_seq.load(core::sync::atomic::Ordering::Relaxed) };
                let same_park = seq == park_seq;
                let may_cancel = match mode
                {
                    CancelMode::Exit => true,
                    CancelMode::Upcall => false,
                    CancelMode::Timeout { .. } =>
                    {
                        // SAFETY: tcb is valid and its sched_lock, under which
                        // in_fault_delivery is written, is held.
                        same_park && !unsafe { (*tcb).in_fault_delivery }
                    }
                };
                #[expect(
                    clippy::multiple_unsafe_ops_per_block,
                    reason = "every read is of a tcb field its held sched_lock serialises"
                )]
                // SAFETY: tcb is valid and its sched_lock is held.
                let bound = unsafe {
                    (*tcb).state == crate::sched::thread::ThreadState::Blocked
                        && (*tcb).ipc_state == IpcThreadState::BlockedOnReply
                        && core::ptr::eq((*tcb).blocked_on_object, blocked_on)
                };
                if bound && may_cancel
                {
                    // The cancelled caller gets its turn back and claims the
                    // binding, its last access to the server.
                    // SAFETY: the binding of tcb to server is re-read under
                    // tcb's held sched_lock.
                    let cancelled = unsafe { crate::sched::turn::claim_as_caller(server, tcb) };
                    // We cancelled the pending reply wake; release the
                    // wake-in-flight claim endpoint_call/recv set when this
                    // thread became BlockedOnReply, so a concurrent
                    // dealloc_object(Thread) does not wait for a wake that will
                    // never fire (#160). The CAS win is the episode claim:
                    // stamp Interrupted, so a caller the timer expires takes
                    // the error path instead of reading a stale ipc_msg.
                    if cancelled
                    {
                        // A timed call's entry ends with its episode.
                        // SAFETY: tcb is valid, its park was just claimed by
                        // the CAS and not yet woken; no sleep-list lock is
                        // held.
                        unsafe { crate::ipc::cancel_timed_entry(tcb) };
                        // SAFETY: tcb is valid, and the won CAS is this
                        // cancel's exclusive claim.
                        unsafe {
                            crate::sched::thread::stamp_park_deposit(tcb, mode.disposition());
                        }
                        // SAFETY: tcb is valid and its sched_lock is held.
                        unsafe { clear_park_binding(tcb) };
                        // The timer's cancel keeps the claim the reply
                        // binding set, for the wake its caller makes.
                        claimed = matches!(mode, CancelMode::Timeout { .. });
                        if !claimed
                        {
                            // SAFETY: tcb is valid; wake_in_flight is atomic,
                            // released inside the won claim's hold.
                            unsafe {
                                (*tcb)
                                    .wake_in_flight
                                    .store(0, core::sync::atomic::Ordering::Release);
                            }
                        }
                    }
                }
                // SAFETY: tcb is valid (contract).
                let lock = unsafe { &(*tcb).sched_lock };
                // SAFETY: pairs with the lock_raw above, whose `saved` this is.
                unsafe { lock.unlock_raw(saved) };
            }
        }

        IpcThreadState::BlockedOnFault =>
        {
            // Mirror BlockedOnReply: `blocked_on` is the handler (server) TCB,
            // whose `reply_tcb` points at this faulter. CAS-clear it so a later
            // handler reply cannot double-wake. On a successful cancel, mark the
            // disposition Redeliver, which closes the episode (only a teardown
            // reaches this arm, whose thread never resumes to read it), and
            // release the wake-in-flight claim. If
            // the CAS loses, a genuine reply already won and committed its own
            // disposition — leave it untouched.
            if !blocked_on.is_null()
            {
                #[expect(
                    clippy::cast_ptr_alignment,
                    reason = "blocked_on_object stores type-erased pointer; original allocation \
                              guarantees alignment"
                )]
                let server = blocked_on.cast::<crate::sched::thread::ThreadControlBlock>();
                // SAFETY: tcb is valid (contract).
                let lock = unsafe { &(*tcb).sched_lock };
                // SAFETY: no lock is held (contract); paired with the
                // unlock_raw below on every path.
                let saved = unsafe { lock.lock_raw() };
                #[expect(
                    clippy::multiple_unsafe_ops_per_block,
                    reason = "every read is of a tcb field its held sched_lock serialises"
                )]
                // SAFETY: tcb is valid and its sched_lock is held.
                let bound = unsafe {
                    (*tcb).state == crate::sched::thread::ThreadState::Blocked
                        && (*tcb).ipc_state == IpcThreadState::BlockedOnFault
                        && core::ptr::eq((*tcb).blocked_on_object, blocked_on)
                };
                if bound
                {
                    // As in the BlockedOnReply arm above.
                    // SAFETY: the binding of tcb to server is re-read under
                    // tcb's held sched_lock.
                    let cancelled = unsafe { crate::sched::turn::claim_as_caller(server, tcb) };
                    if cancelled
                    {
                        // SAFETY: tcb is valid; fault_outcome is atomic, and
                        // the won CAS makes this the episode's sole depositor.
                        unsafe {
                            (*tcb).fault_outcome.store(
                                crate::ipc::fault::FAULT_OUTCOME_REDELIVER,
                                core::sync::atomic::Ordering::Release,
                            );
                        }
                        // CAS win = episode claim (fault disposition lives
                        // in fault_outcome; stamp the episode only).
                        // SAFETY: tcb is valid, and the won CAS is this
                        // cancel's exclusive claim.
                        unsafe { crate::sched::thread::stamp_deposit_episode(tcb) };
                        // SAFETY: tcb is valid and its sched_lock is held.
                        unsafe { clear_park_binding(tcb) };
                        // SAFETY: tcb is valid; wake_in_flight is atomic,
                        // released inside the won claim's hold.
                        unsafe {
                            (*tcb)
                                .wake_in_flight
                                .store(0, core::sync::atomic::Ordering::Release);
                        }
                    }
                }
                // SAFETY: tcb is valid (contract).
                let lock = unsafe { &(*tcb).sched_lock };
                // SAFETY: pairs with the lock_raw above, whose `saved` this is.
                unsafe { lock.unlock_raw(saved) };
            }
        }

        IpcThreadState::BlockedOnNotification =>
        {
            // SAFETY: tcb is valid and no lock is held (contract).
            let held = unsafe {
                lock_park_source(tcb, (ipc_state, blocked_on, park_seq), mode, &mut contended)
            };
            if let Some(held) = held
            {
                #[expect(
                    clippy::cast_ptr_alignment,
                    reason = "blocked_on_object stores type-erased pointer; original allocation \
                              guarantees alignment"
                )]
                let sig = blocked_on.cast::<NotificationState>();
                // SAFETY: `held` holds sig.lock on the live notification the
                // binding names, which serialises its waiter queue.
                let waiters = unsafe { &mut (*sig).waiters };
                // Claim = the removal from the waiter queue under sig.lock
                // (every genuine waker claims under the same lock). A lost
                // race means the waker's deposit stands and the resume
                // delivers it (fail-open), or a concurrent cancel already
                // claimed and stamped it, or the thread's own
                // dealloc_object(Thread) unlinked it as it dies.
                // SAFETY: tcb is valid and `held` holds sig.lock, the queue's
                // owning lock.
                let removed = unsafe { waiters.remove(tcb) };
                if removed
                {
                    // Re-derive the observer flag like every other
                    // waiter-removal site; leaving it set would pin all
                    // future sends onto the slow path.
                    // SAFETY: `held` holds sig.lock on the live notification.
                    unsafe { (*sig).refresh_observer() };
                    // A timed wait's entry goes with the waiter, under
                    // sig.lock, as at every waiter claim.
                    // SAFETY: tcb is valid, its park was just claimed by the
                    // removal under sig.lock and not yet woken;
                    // a sleep-list lock is a leaf under both held locks and is
                    // not held.
                    unsafe { crate::ipc::cancel_timed_entry(tcb) };
                    // SAFETY: tcb is valid, and the won removal under
                    // sig.lock is this cancel's exclusive claim.
                    unsafe { crate::sched::thread::stamp_park_deposit(tcb, mode.disposition()) };
                    // SAFETY: tcb is valid and `held` holds its sched_lock.
                    unsafe { clear_park_binding(tcb) };
                    // SAFETY: tcb is valid and `held` holds its sched_lock,
                    // inside the hold of the claim just won.
                    claimed = unsafe { keep_wake(tcb, mode) };
                }
                // SAFETY: `held` came from lock_bound_source and both its
                // locks are still held.
                unsafe { held.unlock() };
            }
        }

        IpcThreadState::BlockedOnEventQueue =>
        {
            // SAFETY: tcb is valid and no lock is held (contract).
            let held = unsafe {
                lock_park_source(tcb, (ipc_state, blocked_on, park_seq), mode, &mut contended)
            };
            if let Some(held) = held
            {
                #[expect(
                    clippy::cast_ptr_alignment,
                    reason = "blocked_on_object stores type-erased pointer; original allocation \
                              guarantees alignment"
                )]
                let eq = blocked_on.cast::<EventQueueState>();
                // SAFETY: `held` holds eq.lock on the live event queue the
                // binding names, which serialises its waiter queue.
                let waiters = unsafe { &mut (*eq).waiters };
                // Claim = the removal from the waiter queue under eq.lock; a
                // lost race means a genuine wake's deposit stands
                // (fail-open), or a concurrent cancel already claimed and
                // stamped it, or the thread's own dealloc_object(Thread)
                // unlinked it as it dies.
                // SAFETY: tcb is valid and `held` holds eq.lock, the queue's
                // owning lock.
                let removed = unsafe { waiters.remove(tcb) };
                if removed
                {
                    // A timed wait's entry goes with the waiter, under
                    // eq.lock, as at every waiter claim.
                    // SAFETY: tcb is valid, its park was just claimed by the
                    // removal under eq.lock and not yet woken;
                    // a sleep-list lock is a leaf under both held locks and is
                    // not held.
                    unsafe { crate::ipc::cancel_timed_entry(tcb) };
                    // SAFETY: tcb is valid, and the won removal under eq.lock
                    // is this cancel's exclusive claim.
                    unsafe { crate::sched::thread::stamp_park_deposit(tcb, mode.disposition()) };
                    // SAFETY: tcb is valid and `held` holds its sched_lock.
                    unsafe { clear_park_binding(tcb) };
                    // SAFETY: tcb is valid and `held` holds its sched_lock,
                    // inside the hold of the claim just won.
                    claimed = unsafe { keep_wake(tcb, mode) };
                }
                // SAFETY: `held` came from lock_bound_source and both its
                // locks are still held.
                unsafe { held.unlock() };
            }
        }

        IpcThreadState::BlockedOnWaitSet =>
        {
            // SAFETY: tcb is valid and no lock is held (contract).
            let held = unsafe {
                lock_park_source(tcb, (ipc_state, blocked_on, park_seq), mode, &mut contended)
            };
            if let Some(held) = held
            {
                #[expect(
                    clippy::cast_ptr_alignment,
                    reason = "blocked_on_object stores type-erased pointer; original allocation \
                              guarantees alignment"
                )]
                let ws = blocked_on.cast::<WaitSetState>();
                // SAFETY: `held` holds ws.lock on the live wait set the
                // binding names, which serialises its waiter queue.
                let waiters = unsafe { &mut (*ws).waiters };
                // Claim = the removal from the waiter queue under ws.lock;
                // a lost race means a genuine wake's deposit stands
                // (fail-open), or a concurrent cancel already claimed and
                // stamped it, or the thread's own dealloc_object(Thread)
                // unlinked it as it dies.
                // SAFETY: tcb is valid and `held` holds ws.lock, the queue's
                // owning lock.
                let removed = unsafe { waiters.remove(tcb) };
                if removed
                {
                    // A timed wait's entry goes with the waiter, under
                    // ws.lock, as at every waiter claim.
                    // SAFETY: tcb is valid, its park was just claimed by the
                    // removal under ws.lock and not yet woken; no sleep-list
                    // lock is held.
                    unsafe { crate::ipc::cancel_timed_entry(tcb) };
                    // SAFETY: tcb is valid, and the won removal under ws.lock
                    // is this cancel's exclusive claim.
                    unsafe { crate::sched::thread::stamp_park_deposit(tcb, mode.disposition()) };
                    // SAFETY: tcb is valid and `held` holds its sched_lock.
                    unsafe { clear_park_binding(tcb) };
                    // SAFETY: tcb is valid and `held` holds its sched_lock,
                    // inside the hold of the claim just won.
                    claimed = unsafe { keep_wake(tcb, mode) };
                }
                // SAFETY: `held` came from lock_bound_source and both its
                // locks are still held.
                unsafe { held.unlock() };
            }
        }

        // A plain sleeper, cancelled (or found claimed) under sched_lock above.
        IpcThreadState::None =>
        {}
    }
    if claimed
    {
        CancelOutcome::Won
    }
    else if contended
    {
        CancelOutcome::Contended
    }
    else
    {
        CancelOutcome::Lost
    }
}

/// Lock the source a cancel's snapshotted park `(ipc_state, blocked_on,
/// park_seq)` names, through `ipc::lock_bound_source`, or, for the timer's
/// expiry with [`ExpiryLock::Tries`], through `ipc::lock_bound_source_bounded` with
/// at most [`TIMER_SOURCE_TRIES`] tries, setting `contended` when the tries
/// ran out.
/// `None` holds no lock.
///
/// [`TIMER_SOURCE_TRIES`]: crate::sched::TIMER_SOURCE_TRIES
///
/// # Safety
/// As for `ipc::lock_bound_source`.
#[cfg(not(test))]
unsafe fn lock_park_source(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    (ipc_state, blocked_on, park_seq): (crate::sched::thread::IpcThreadState, *mut u8, u32),
    mode: CancelMode,
    contended: &mut bool,
) -> Option<crate::ipc::BoundSource>
{
    if !matches!(
        mode,
        CancelMode::Timeout {
            lock: ExpiryLock::Tries,
            ..
        }
    )
    {
        // SAFETY: this fn's contract is lock_bound_source's.
        return unsafe {
            crate::ipc::lock_bound_source(tcb, ipc_state, blocked_on, Some(park_seq))
        };
    }
    // SAFETY: this fn's contract is lock_bound_source_bounded's.
    match unsafe {
        crate::ipc::lock_bound_source_bounded(
            tcb,
            ipc_state,
            blocked_on,
            Some(park_seq),
            crate::sched::TIMER_SOURCE_TRIES,
        )
    }
    {
        crate::ipc::BoundLock::Held(held) => Some(held),
        crate::ipc::BoundLock::Unbound => None,
        crate::ipc::BoundLock::Contended =>
        {
            *contended = true;
            None
        }
    }
}

/// `SYS_THREAD_SET_FAULT_HANDLER` (32): bind or clear a thread's fault-handler
/// endpoint for the fault classes a mask selects.
///
/// arg0 = Thread cap index (must have CONTROL) — the thread whose handler is set.
/// arg1 = Endpoint cap index, or `0` to **unbind**.
/// arg2 = reserved; MUST be `0`. The fault message badge is the derivation
///        badge of the arg1 cap, never a binder-supplied value
///        (`docs/fault-handling.md` § Security).
/// arg3 = `fault_class_mask`: [`syscall::FAULT_CLASS_ALL`], or a nonzero
///        combination of [`syscall::FAULT_CLASS_VM`],
///        [`syscall::FAULT_CLASS_EXCEPTION`], and
///        [`syscall::FAULT_CLASS_UPCALL`]; the classes it leaves out keep
///        their bindings.
///
/// Each selected class's binding takes its own reference on the endpoint object
/// for the binding's lifetime (see `docs/fault-handling.md` § Liveness);
/// rebinding / unbinding / thread destruction releases it. The target Thread
/// and the endpoint are pinned for the call (`lookup_cap`), so a concurrent
/// delete of either one's last capability frees it only after the binding is
/// published. The endpoint and its badge are published as one unit per class
/// under the target's `sched_lock`, the lock `ipc::fault::fault_dispatch` reads
/// them under.
///
/// A change of a class's binding (another endpoint, another badge, or an
/// unbind) cancels the fault delivery of that class in flight on the target
/// through the binding it replaces, unless a reply or another cancellation gave that delivery its
/// disposition first; the faulting thread then delivers the fault again under
/// the binding current when it next runs, and with none bound the fault is
/// unhandled (`ipc::fault::redeliver_in_flight`; `docs/fault-handling.md`
/// § Delivery, Resume, and Kill). A rebind to the same endpoint and badge
/// cancels nothing.
///
/// Binding requires only a valid `Endpoint` cap — `CONTROL` on the thread is
/// the authority; the endpoint cap names where this thread's
/// kernel-unresolvable faults are delivered and, by its badge, how they are
/// attributed.
///
/// Returns 0 on success; `InvalidArgument` for a nonzero arg2 or a mask
/// `ipc::fault::classes_of_mask` refuses (zero, or a bit no class defines).
#[cfg(not(test))]
pub fn sys_thread_set_fault_handler(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::object::{EndpointObject, ThreadObject};
    use crate::cap::slot::{EpRights, ThreadRights};
    use crate::syscall::current_tcb;

    let thread_idx = tf.arg(0);
    let endpoint_idx = tf.arg(1);
    let reserved = tf.arg(2);
    let fault_class_mask = tf.arg(3);

    // arg2 once carried a binder-chosen badge; it is reserved so a caller still
    // passing one fails loudly instead of having its value ignored.
    if reserved != 0
    {
        return Err(SyscallError::InvalidArgument);
    }
    let selected = crate::ipc::fault::classes_of_mask(fault_class_mask)
        .ok_or(SyscallError::InvalidArgument)?;

    // SAFETY: current_tcb() returns current thread; valid in syscall context.
    let caller_tcb = unsafe { current_tcb() };
    if caller_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*caller_tcb).cspace };

    // SAFETY: caller_cspace validated; CONTROL required to mutate the target.
    let thread_slot =
        unsafe { super::lookup_cap(caller_cspace, thread_idx, ThreadRights::CONTROL) }?;
    let target_tcb = {
        let obj = thread_slot.object.ok_or(SyscallError::InvalidCapability)?;
        // SAFETY: tag confirmed Thread; pointer is valid ThreadObject.
        let to = unsafe { &*(obj.as_ptr().cast::<ThreadObject>()) };
        to.tcb
    };
    if target_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // Resolve the new handler object (index 0 = unbind), pinned until the
    // binding's own reference is taken below.
    let ep_slot = if endpoint_idx == 0
    {
        None
    }
    else
    {
        // SAFETY: caller_cspace validated; no specific endpoint right required.
        Some(unsafe { super::lookup_cap(caller_cspace, endpoint_idx, EpRights::NONE) }?)
    };
    let (new_ep, new_badge): (*mut EndpointObject, u64) = match &ep_slot
    {
        None => (core::ptr::null_mut(), 0),
        Some(slot) =>
        {
            let obj = slot.object.ok_or(SyscallError::InvalidCapability)?;
            let p = obj.as_ptr().cast::<EndpointObject>();
            (p, slot.badge)
        }
    };

    // Take one reference per selected class before publishing, so the object
    // cannot be freed between publish and a faulter's load: each class's
    // binding holds its own.
    let mut new = [(core::ptr::null_mut(), 0); crate::ipc::fault::FAULT_CLASSES];
    for (binding, &chosen) in new.iter_mut().zip(&selected)
    {
        if chosen
        {
            if !new_ep.is_null()
            {
                // SAFETY: new_ep is the EndpointObject `ep_slot` pins.
                unsafe { (*new_ep).header.inc_ref() };
            }
            *binding = (new_ep, new_badge);
        }
    }

    // SAFETY: target_tcb is the TCB of the Thread object `thread_slot` pins,
    // and no lock is held; `new` carries one reference per selected non-null
    // endpoint.
    unsafe { apply_bindings(target_tcb, selected, new) };
    Ok(0)
}

/// Publish `new` as `tcb`'s binding for each `selected` class, cancel a
/// delivery the change makes stale, and release the replaced bindings'
/// references.
///
/// The bindings are published as one unit per class under the target's
/// `sched_lock` (`ipc::fault::publish_bindings`): `fault_dispatch` reads a
/// class's pair under the same lock and takes its own reference on the
/// endpoint before unlocking, so the release of a replaced binding cannot
/// free an endpoint a delivery still uses, and no faulter pairs one
/// binding's endpoint with another's badge. The same hold decides whether
/// the change cancels a delivery in flight: one `pin_binding` opened under a
/// replaced binding of the same class (it opens a delivery under this lock),
/// when that binding changed. That delivery is cancelled so the faulting
/// thread makes it again under the new binding (with none, the fault is
/// unhandled), before the replaced references go: a release that destroys
/// an old endpoint would otherwise claim a still-queued delivery with a kill
/// outcome (docs/fault-handling.md § Delivery, Resume, and Kill). A rebind
/// to the same endpoint nets to no reference change.
///
/// # Safety
/// `tcb` must be a valid TCB the caller pins, other than the calling
/// thread's when a delivery may be in flight on it (a thread inside a syscall
/// has none); each non-null endpoint of a selected class in `new` carries a
/// reference the caller passes to the binding; no lock is held.
#[cfg(not(test))]
unsafe fn apply_bindings(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    selected: [bool; crate::ipc::fault::FAULT_CLASSES],
    new: [crate::ipc::fault::Binding; crate::ipc::fault::FAULT_CLASSES],
)
{
    // SAFETY: caller contract.
    let (old, redeliver) = unsafe { crate::ipc::fault::publish_bindings(tcb, selected, new) };
    if let Some(class) = redeliver
    {
        // SAFETY: tcb is pinned and has a delivery in flight, so it is not
        // the caller; class < FAULT_CLASSES; no lock is held.
        unsafe { crate::ipc::fault::redeliver_in_flight(tcb, class) };
    }
    // SAFETY: each replaced endpoint's reference passed to this call; syscall
    // context with interrupts disabled and no lock held.
    unsafe { crate::ipc::fault::release_endpoints(old) };
}

/// The TCB of the Thread cap `idx` in `cspace`, which must carry `CONTROL`,
/// with the pin that keeps its object live while the returned pin is held.
///
/// # Errors
/// `InvalidCapability` for a slot that names no live Thread; the errors of
/// `lookup_cap` (`InsufficientRights` without `CONTROL`).
///
/// # Safety
/// `cspace` must be the calling thread's `CSpace`; no lock is held.
#[cfg(not(test))]
unsafe fn control_thread(
    cspace: *mut crate::cap::cspace::CSpace,
    idx: u64,
) -> Result<
    (
        super::PinnedCap,
        *mut crate::sched::thread::ThreadControlBlock,
    ),
    SyscallError,
>
{
    // SAFETY: this fn's contract is thread_with_rights's.
    unsafe { thread_with_rights(cspace, idx, crate::cap::slot::ThreadRights::CONTROL) }
}

/// The TCB of the Thread cap `idx` in `cspace`, which must carry `rights`,
/// with the pin that keeps its object live while the returned pin is held.
///
/// # Errors
/// `InvalidCapability` for a slot that names no live Thread; the errors of
/// `lookup_cap` (`InsufficientRights` without `rights`).
///
/// # Safety
/// `cspace` must be the calling thread's `CSpace`; no lock is held.
#[cfg(not(test))]
pub(super) unsafe fn thread_with_rights(
    cspace: *mut crate::cap::cspace::CSpace,
    idx: u64,
    rights: crate::cap::slot::ThreadRights,
) -> Result<
    (
        super::PinnedCap,
        *mut crate::sched::thread::ThreadControlBlock,
    ),
    SyscallError,
>
{
    use crate::cap::object::ThreadObject;
    // SAFETY: cspace valid per contract; lookup_cap checks tag and rights.
    let pin = unsafe { super::lookup_cap(cspace, idx, rights) }?;
    let obj = pin.object.ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: tag confirmed Thread; `pin` keeps the ThreadObject live.
    let tcb = unsafe { (*obj.as_ptr().cast::<ThreadObject>()).tcb };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    Ok((pin, tcb))
}

/// `SYS_THREAD_GET_FAULT_HANDLER` (56): read a thread's fault-handler binding
/// for one fault class.
///
/// arg0 = Thread cap index (must have CONTROL).
/// arg1 = the class, exactly one class bit ([`syscall::FAULT_CLASS_VM`],
///        [`syscall::FAULT_CLASS_EXCEPTION`], or [`syscall::FAULT_CLASS_UPCALL`]).
///
/// Returns `1` when the class is bound and `0` when it is not, with the bound
/// badge in the secondary return register (`0` when unbound). The pair is
/// read once under the target's `sched_lock`, where binders publish it, so
/// the badge is the one bound with the endpoint the flag reports. No
/// endpoint, capability, or kernel address crosses: the badge is the
/// derivation badge of a cap the binder held (`docs/fault-handling.md`
/// § Fault-Handler Binding; `core/kernel/docs/cross-boundary-disclosure.md`).
///
/// # Errors
/// `InvalidArgument` for any other arg1 (checked first); `InvalidCapability`
/// and `InsufficientRights` for the thread cap.
#[cfg(not(test))]
pub fn sys_thread_get_fault_handler(tf: UserFrame) -> Result<u64, SyscallError>
{
    use core::sync::atomic::Ordering;
    let class = crate::ipc::fault::class_of_bit(tf.arg(1)).ok_or(SyscallError::InvalidArgument)?;
    // SAFETY: current_tcb() returns current thread; valid in syscall context.
    let caller_tcb = unsafe { crate::syscall::current_tcb() };
    if caller_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*caller_tcb).cspace };
    // SAFETY: no lock is held.
    let (_pin, tcb) = unsafe { control_thread(caller_cspace, tf.arg(0)) }?;
    // `class_of_bit` returns a class below FAULT_CLASSES, the length of both
    // binding arrays.
    // SAFETY: tcb is pinned by `_pin`; the binding entries are atomics, read
    // through shared references.
    let handlers = unsafe { &(*tcb).fault_handlers };
    // SAFETY: as for `handlers`.
    let badges = unsafe { &(*tcb).fault_badges };
    let (handler, badge_word) = handlers
        .get(class)
        .zip(badges.get(class))
        .ok_or(SyscallError::InvalidArgument)?;
    // SAFETY: tcb is pinned by `_pin`.
    let lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: no lock is held; lock_raw paired with the unlock_raw below; the
    // binding pair is published under this lock.
    let saved = unsafe { lock.lock_raw() };
    let bound = !handler.load(Ordering::Acquire).is_null();
    let badge = if bound
    {
        badge_word.load(Ordering::Relaxed)
    }
    else
    {
        0
    };
    // SAFETY: tcb is pinned by `_pin`.
    let lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: pairs with the lock_raw above, whose `saved` this is.
    unsafe { lock.unlock_raw(saved) };
    let flag = u64::from(bound);
    tf.set_ipc_return(flag, badge);
    Ok(flag)
}

/// `SYS_THREAD_POST_UPCALL` (58): post an asynchronous upcall to a thread.
///
/// arg0 = Thread cap index (must have UPCALL, and CONTROL beside it for
/// `UPCALL_ANY_INSTRUCTION`).
/// arg1 = cookie, delivered uninterpreted as the upcall message's data word 1.
/// arg2 = flags: `UPCALL_ANY_INSTRUCTION` or 0.
///
/// The upcall is delivered through the thread's `FAULT_CLASS_UPCALL` binding
/// at its next delivery point (`docs/fault-handling.md` § Asynchronous
/// Upcalls; [`crate::ipc::upcall::post`]).
///
/// # Errors
/// `InvalidArgument` for an undefined flag bit; `InvalidCapability` for a slot
/// that names no live Thread; `InsufficientRights` without the rights above;
/// `InvalidState` for a `Created` or `Exited` thread or one with no upcall
/// handler bound; `QueueFull` while an upcall is pending on the thread.
#[cfg(not(test))]
pub fn sys_thread_post_upcall(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::slot::ThreadRights;
    let flags = tf.arg(2);
    if flags & !syscall::UPCALL_ANY_INSTRUCTION != 0
    {
        return Err(SyscallError::InvalidArgument);
    }
    let any_instruction = flags & syscall::UPCALL_ANY_INSTRUCTION != 0;
    let rights = if any_instruction
    {
        ThreadRights::UPCALL | ThreadRights::CONTROL
    }
    else
    {
        ThreadRights::UPCALL
    };
    // SAFETY: current_tcb() returns current thread; valid in syscall context.
    let caller_tcb = unsafe { crate::syscall::current_tcb() };
    if caller_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*caller_tcb).cspace };
    // SAFETY: no lock is held.
    let (_pin, tcb) = unsafe { thread_with_rights(caller_cspace, tf.arg(0), rights) }?;
    // SAFETY: tcb is pinned by `_pin`; syscall context, no lock held.
    unsafe { crate::ipc::upcall::post(tcb, tf.arg(1), any_instruction) }?;
    Ok(0)
}

/// `SYS_THREAD_SET_RUN_LIMIT` (78): set a thread's run limit.
///
/// arg0 = Thread cap index (must have CONTROL).
/// arg1 = `SchedControl` cap index (presence only: no rights bit and no
/// band is checked).
/// arg2 = Limit in timer ticks, 0 for none; at most `u32::MAX`.
///
/// Sets the limit, sets the thread's count to zero and drops a run-limit fault
/// pending on it (core/kernel/docs/scheduler.md § Run Limit).
///
/// Returns 0 on success.
#[cfg(not(test))]
pub fn sys_thread_set_run_limit(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::slot::{SchedRights, ThreadRights};
    use crate::syscall::current_tcb;

    let thread_idx = tf.arg(0);
    let sched_idx = tf.arg(1);
    // Validate the full 64-bit argument: a value above u32 is out of range,
    // not its low word.
    let limit = u32::try_from(tf.arg(2)).map_err(|_| SyscallError::InvalidArgument)?;

    // SAFETY: current_tcb() returns the current thread in syscall context.
    let caller_tcb = unsafe { current_tcb() };
    if caller_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*caller_tcb).cspace };

    // Setting a limit requires a SchedControl cap. Presence-only: no rights
    // bit and no band to check.
    // SAFETY: caller_cspace validated; lookup_cap checks the tag.
    let _sched = unsafe { super::lookup_cap(caller_cspace, sched_idx, SchedRights::NONE) }?;
    // SAFETY: caller_cspace validated; thread_with_rights checks tag and rights.
    let (_pin, target_tcb) =
        unsafe { thread_with_rights(caller_cspace, thread_idx, ThreadRights::CONTROL) }?;

    // SAFETY: target_tcb is a valid TCB the pin keeps live; no lock is held.
    unsafe { crate::sched::run_limit::set(target_tcb, limit) };
    Ok(0)
}

/// `SYS_THREAD_SET_PRIORITY` (37): change a thread's priority.
///
/// arg0 = Thread cap index (must have CONTROL).
/// arg1 = the level, in `[PRIORITY_MIN, PRIORITY_MAX]`.
/// arg2 = `SchedControl` cap index, whose `[min, max]` band covers the level.
///
/// The Thread cap authorises the change of that thread, and the `SchedControl`
/// cap the level, always: no thread sets a level by itself. The change is
/// `sched::set_priority`'s.
///
/// Returns 0 on success, whatever the thread's state.
///
/// # Errors
/// - `InvalidArgument`: the level is outside `[PRIORITY_MIN, PRIORITY_MAX]`.
/// - `InvalidCapability`: no current thread, arg2 names no `SchedControl` cap,
///   or arg0 no Thread cap.
/// - `InsufficientRights`: the band does not cover the level, or the Thread cap
///   lacks CONTROL.
#[cfg(not(test))]
pub fn sys_thread_set_priority(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::object::{SchedControlObject, ThreadObject};
    use crate::cap::slot::{SchedRights, ThreadRights};
    use syscall::{PRIORITY_MAX, PRIORITY_MIN};

    let thread_idx = tf.arg(0);
    // A value above u8 is out of range, not its low byte.
    let level = u8::try_from(tf.arg(1)).map_err(|_| SyscallError::InvalidArgument)?;
    let sched_idx = tf.arg(2);

    if !(PRIORITY_MIN..=PRIORITY_MAX).contains(&level)
    {
        return Err(SyscallError::InvalidArgument);
    }
    // Every later use, the run-queue index among them, reads the level clamped
    // as data, so a path past a mispredicted refusal links level 0, never a
    // queue past the array (core/kernel/docs/capability-internals.md
    // § Speculative-Execution Hardening). The clamped level is at most
    // `PRIORITY_MAX`, so the narrowing cannot fail.
    let level = u8::try_from(crate::arch::nospec::mask_index(
        usize::from(level),
        usize::from(PRIORITY_MAX).saturating_add(1),
    ))
    .unwrap_or(0);

    // SAFETY: current_tcb() returns the current thread; syscall context.
    let caller_tcb = unsafe { crate::syscall::current_tcb() };
    if caller_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*caller_tcb).cspace };

    // Presence only: a SchedControl cap has no rights bit to check.
    // SAFETY: caller_cspace validated; lookup_cap checks the tag.
    let sched_slot = unsafe { super::lookup_cap(caller_cspace, sched_idx, SchedRights::NONE) }?;
    let sched_obj = sched_slot.object.ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: tag confirmed SchedControl; pointer is a valid SchedControlObject.
    let sched = unsafe { &*(sched_obj.as_ptr().cast::<SchedControlObject>()) };
    if level < sched.min || level > sched.max
    {
        return Err(SyscallError::InsufficientRights);
    }

    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let thread_slot =
        unsafe { super::lookup_cap(caller_cspace, thread_idx, ThreadRights::CONTROL) }?;
    let thread_obj = thread_slot.object.ok_or(SyscallError::InvalidCapability)?;
    // SAFETY: tag confirmed Thread; pointer is a valid ThreadObject.
    let target_tcb = unsafe { &*(thread_obj.as_ptr().cast::<ThreadObject>()) }.tcb;
    if target_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // SAFETY: target_tcb is the TCB of the Thread object `thread_slot` pins for
    // the call; the level is settable; no lock is held.
    unsafe { crate::sched::set_priority(target_tcb, level) };
    Ok(0)
}

/// `SYS_THREAD_SET_AFFINITY` (38): set a thread's CPU affinity.
///
/// arg0 = Thread cap index (must have CONTROL).
/// arg1 = CPU ID, or `AFFINITY_ANY` (`u32::MAX`) to clear hard affinity.
///
/// Active migration semantics:
/// - **Ready** elsewhere: dequeued from its current CPU's run queue and
///   re-enqueued on the new target via `migrate_ready_thread`.
/// - **Running** elsewhere: a wakeup IPI is delivered to the CPU running
///   it. The wakeup IPI handler does not itself call `schedule()`; the
///   running thread observes the new affinity at its next `schedule()` entry
///   (its CPU's next timer tick, its preemption by an outranking thread at a
///   return to user mode, voluntary yield, or IPC block). The
///   affinity-vs-current-CPU check in `schedule()` then routes the
///   re-enqueue cross-CPU to the new target. Worst-case latency is
///   one time slice.
/// - **Blocked / Stopped / Created**: the new affinity takes effect on
///   the next enqueue (`enqueue_and_wake` on wake, `sys_thread_start` on
///   start, the release of an address-space hold), each of which re-reads the
///   affinity under the thread's `sched_lock` at its link.
///
/// The affinity write, the `resident_cpu` / `state` reads, and the action run
/// under the target's `sched_lock`, and the IPI is sent after it is released.
/// `lookup_cap` pins the target for the call, so a concurrent delete of its
/// last capability frees the TCB only after the call
/// (`core/kernel/docs/syscalls.md` § `SYS_THREAD_SET_AFFINITY`).
///
/// Returns 0 on success.
///
/// # Errors
/// - `InvalidCapability`: no current thread, or arg0 names no Thread cap.
/// - `InsufficientRights`: the cap lacks CONTROL.
/// - `InvalidArgument`: `cpu_id` is neither `AFFINITY_ANY` nor an online CPU.
#[cfg(not(test))]
pub fn sys_thread_set_affinity(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::object::ThreadObject;
    use crate::cap::slot::ThreadRights;
    use crate::sched::AFFINITY_ANY;
    use crate::syscall::current_tcb;
    use core::sync::atomic::Ordering;

    let thread_idx = tf.arg(0);
    // A value above u32 names no CPU and is not AFFINITY_ANY; reject it rather
    // than its low word.
    let cpu_id = u32::try_from(tf.arg(1)).map_err(|_| SyscallError::InvalidArgument)?;

    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let caller_tcb = unsafe { current_tcb() };
    if caller_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
    let caller_cspace = unsafe { (*caller_tcb).cspace };

    // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
    let thread_slot =
        unsafe { super::lookup_cap(caller_cspace, thread_idx, ThreadRights::CONTROL) }?;

    let target_tcb = {
        let obj = thread_slot.object.ok_or(SyscallError::InvalidCapability)?;
        // SAFETY: tag confirmed Thread; pointer is valid ThreadObject.
        let to = unsafe { &*(obj.as_ptr().cast::<ThreadObject>()) };
        to.tcb
    };

    if target_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // Validate: must be AFFINITY_ANY or a known online CPU.
    if cpu_id != AFFINITY_ANY
    {
        let cpu_count = crate::sched::CPU_COUNT.load(Ordering::Relaxed);
        if cpu_id >= cpu_count
        {
            return Err(SyscallError::InvalidArgument);
        }
    }

    // `cpu_affinity`, `resident_cpu`, and `state` are in the Scheduling field
    // group, whose serializer is the target's `sched_lock`
    // (core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership). Hold
    // it across the affinity write, the reads, and the migration, so the load
    // balancer's re-check and `schedule()`'s requeue (both under the same lock)
    // see the write and the state cannot change under the decision. `lock_raw`
    // disables interrupts, so no local timer-driven `schedule()` runs inside the
    // section either. The IPI to the CPU that must act is sent after the unlock.
    // SAFETY: target_tcb is the TCB of the Thread object `thread_slot` pins for
    // the call.
    let lock = unsafe { &(*target_tcb).sched_lock };
    // SAFETY: no lock is held; paired with the unlock_raw below.
    let tcb_sched_saved = unsafe { lock.lock_raw() };

    // SAFETY: as above; every access is under the held sched_lock.
    let prod_cpu = unsafe { set_affinity_locked(target_tcb, cpu_id) };

    // SAFETY: target_tcb is still pinned by `thread_slot`.
    let lock = unsafe { &(*target_tcb).sched_lock };
    // SAFETY: paired with the lock_raw above.
    unsafe { lock.unlock_raw(tcb_sched_saved) };

    if let Some(cpu) = prod_cpu
    {
        // SAFETY: set_affinity_locked returns only an online CPU index.
        unsafe { crate::sched::prod_remote_cpu(cpu) };
    }

    Ok(0)
}

/// Write `cpu_id` into `tcb`'s `cpu_affinity` and act on it: migrate a `Ready`
/// thread queued on another CPU, or name the CPU running it. Returns the CPU
/// to prod with the wakeup IPI once the caller releases `sched_lock`, if any.
///
/// # Safety
/// `tcb` is a valid TCB whose `sched_lock` the caller holds, and no scheduler
/// lock is held; `cpu_id` is `AFFINITY_ANY` or below `CPU_COUNT`.
#[cfg(not(test))]
unsafe fn set_affinity_locked(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    cpu_id: u32,
) -> Option<usize>
{
    use crate::sched::AFFINITY_ANY;
    use crate::sched::thread::ThreadState;

    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to a tcb field its held sched_lock serialises"
    )]
    // SAFETY: tcb valid and its sched_lock held (caller contract).
    let (old_cpu, state) = unsafe {
        (*tcb).cpu_affinity = cpu_id;
        ((*tcb).resident_cpu as usize, (*tcb).state)
    };

    // No active migration when affinity is cleared (any-CPU): the load
    // balancer or the next enqueue will place the thread.
    if cpu_id == AFFINITY_ANY
    {
        return None;
    }

    // The caller refused a `cpu_id` at or past `CPU_COUNT`. The per-CPU
    // scheduler accesses below read the CPU clamped as data, so a path past a
    // mispredicted refusal indexes CPU 0, never past the scheduler slab
    // (core/kernel/docs/capability-internals.md § Speculative-Execution
    // Hardening).
    let cpu_count = crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed) as usize;
    let new_cpu = crate::arch::nospec::mask_index(cpu_id as usize, cpu_count);
    if new_cpu == old_cpu
    {
        return None;
    }

    // resident_cpu is only ever written with an in-range CPU index (by
    // enqueue_and_wake, enqueue_ready_thread, schedule(), and the relocate /
    // migrate paths). A value >= CPU_COUNT indicates a corrupted TCB, which we
    // ignore here.
    if old_cpu >= cpu_count
    {
        return None;
    }

    match state
    {
        ThreadState::Ready =>
        {
            // migrate_ready_thread re-checks location under both run-queue
            // locks and declines if the thread is no longer linked on old_cpu
            // (a dequeue for dispatch already took it; `schedule()`'s
            // cross-affinity arm moves it at its next requeue), or not yet
            // linked (`sys_thread_start`'s commit made it Ready; its link,
            // `enqueue_ready_thread`, reads the new affinity under this lock).
            // SAFETY: tcb valid, its sched_lock held, no scheduler lock held;
            // both CPUs < CPU_COUNT.
            let moved = unsafe { crate::sched::migrate_ready_thread(tcb, old_cpu, new_cpu) };
            moved.then_some(new_cpu)
        }
        ThreadState::Running =>
        {
            // The Running thread observes the affinity change at its next
            // schedule() entry (see core/kernel/src/sched/mod.rs schedule() re-enqueue
            // path). The prod's IPI does not itself call schedule(); that entry
            // comes at its CPU's next tick with preemption enabled at the latest.
            Some(old_cpu)
        }
        // The next link routes by the new affinity: enqueue_and_wake and
        // enqueue_ready_thread re-read it under sched_lock (sched::link_cpu)
        // over the target their caller chose without it.
        ThreadState::Created
        | ThreadState::Blocked
        | ThreadState::Stopped
        | ThreadState::Exited => None,
    }
}

/// A reference on the `AddressSpace` object a thread executes in
/// (`sched::pin_thread_aspace`), released on drop. Dropped in syscall context
/// with no lock held, before any park, as a `PinnedCap` is.
#[cfg(not(test))]
struct AspacePin(core::ptr::NonNull<crate::cap::object::KernelObjectHeader>);

#[cfg(not(test))]
impl AspacePin
{
    /// Pin the address space of the thread `thread_idx` names in the caller's
    /// `CSpace`, which must carry `CONTROL`.
    ///
    /// # Errors
    /// - `InvalidCapability`: no current thread, or `thread_idx` names no
    ///   Thread cap.
    /// - `InsufficientRights`: the cap lacks `CONTROL`.
    /// - `InvalidState`: the thread has exited, or has no address space.
    fn of_thread(thread_idx: u64) -> Result<Self, SyscallError>
    {
        use crate::cap::object::ThreadObject;
        use crate::cap::slot::ThreadRights;
        use crate::syscall::current_tcb;

        // SAFETY: current_tcb() returns the running thread, set in syscall context.
        let caller_tcb = unsafe { current_tcb() };
        if caller_tcb.is_null()
        {
            return Err(SyscallError::InvalidCapability);
        }
        // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
        let caller_cspace = unsafe { (*caller_tcb).cspace };
        // SAFETY: caller_cspace validated; lookup_cap checks tag and rights.
        let thread_slot =
            unsafe { super::lookup_cap(caller_cspace, thread_idx, ThreadRights::CONTROL) }?;
        let obj = thread_slot.object.ok_or(SyscallError::InvalidCapability)?;
        // SAFETY: tag confirmed Thread; thread_slot pins the object.
        let target_tcb = unsafe { (*obj.as_ptr().cast::<ThreadObject>()).tcb };
        if target_tcb.is_null()
        {
            return Err(SyscallError::InvalidCapability);
        }
        // SAFETY: target_tcb is valid while thread_slot pins its object; no
        // lock is held.
        unsafe { crate::sched::pin_thread_aspace(target_tcb) }
            .map(Self)
            .ok_or(SyscallError::InvalidState)
    }

    /// The pinned address space.
    fn aspace(&self) -> &crate::mm::address_space::AddressSpace
    {
        let obj = self
            .0
            .as_ptr()
            .cast::<crate::cap::object::AddressSpaceObject>();
        // SAFETY: the reference self holds keeps the object allocated.
        let space = unsafe { (*obj).address_space };
        // SAFETY: the reference self holds keeps the object's wrapper page,
        // and the AddressSpace constructed in it, allocated.
        unsafe { &*space }
    }
}

#[cfg(not(test))]
impl Drop for AspacePin
{
    fn drop(&mut self)
    {
        // SAFETY: of_thread took this reference and nothing else releases
        // it; the pin is dropped in syscall context with interrupts disabled
        // and no lock held, release_ref's preconditions.
        unsafe { crate::cap::object::release_ref(self.0) };
    }
}

/// The target span and the caller's buffer of a thread-memory call, both of its
/// length.
///
/// # Errors
/// - `InvalidArgument`: the length is 0 or above `MAX_THREAD_MEM_COPY`.
/// - `InvalidAddress`: either range is not wholly in the user range
///   ([`UserSpan::new`]).
#[cfg(not(test))]
fn thread_mem_args(tf: UserFrame) -> Result<(UserSpan<Target>, UserSpan<Caller>), SyscallError>
{
    let Ok(len) = usize::try_from(tf.arg(3))
    else
    {
        return Err(SyscallError::InvalidArgument);
    };
    if len == 0 || len > syscall::MAX_THREAD_MEM_COPY
    {
        return Err(SyscallError::InvalidArgument);
    }
    Ok((
        UserSpan::new(tf.arg(1), len)?,
        UserSpan::new(tf.arg(2), len)?,
    ))
}

/// `SYS_THREAD_READ_MEM` (60): copy bytes from a thread's address space into
/// the caller's buffer.
///
/// arg0 = Thread cap index (must have CONTROL).
/// arg1 = Source VA in the thread's address space.
/// arg2 = Destination buffer (caller's user VA).
/// arg3 = Byte count, `1..=MAX_THREAD_MEM_COPY`.
///
/// The thread need not be held. The bytes are staged in the CPU's syscall
/// scratch buffer (`syscall::scratch`) under the target space's page-table
/// lock, then copied out. Returns the count.
///
/// # Errors
/// As in core/kernel/docs/syscalls.md § `SYS_THREAD_READ_MEM` (60), and a
/// [`RestartableError::Faulted`] copy to the buffer, which re-executes the
/// whole call on the caller's resume.
#[cfg(not(test))]
pub fn sys_thread_read_mem(tf: UserFrame) -> Result<u64, RestartableError>
{
    use crate::mm::address_space::UserCopy;

    let (target, buf) = thread_mem_args(tf)?;
    // SAFETY: a syscall handler, which holds `staged` only until it returns
    // and neither parks nor yields meanwhile (a faulted user copy returns,
    // and the call is re-executed from its start).
    let stage = unsafe { super::scratch::thread_mem() };
    // `thread_mem_args` bounds the length by the buffer's size.
    let staged = stage
        .get_mut(..buf.size())
        .ok_or(SyscallError::InvalidArgument)?;
    {
        let pin = AspacePin::of_thread(tf.arg(0))?;
        // SAFETY: pin keeps the space allocated; no lock is held.
        unsafe {
            pin.aspace()
                .copy_user_bytes(target, UserCopy::Read(&mut *staged))
        }?;
    }
    // Nothing before this copy changed anything visible outside the call,
    // so a fault re-executes it from the start.
    // SAFETY: syscall context; no lock is held.
    unsafe { crate::uaccess::copy_to_caller(buf, staged)? };
    Ok(buf.size() as u64)
}

/// `SYS_THREAD_WRITE_MEM` (61): copy bytes from the caller's buffer into a
/// thread's address space.
///
/// arg0 = Thread cap index (must have CONTROL).
/// arg1 = Destination VA in the thread's address space.
/// arg2 = Source buffer (caller's user VA).
/// arg3 = Byte count, `1..=MAX_THREAD_MEM_COPY`.
/// arg4 = Flags: `THREAD_MEM_TEXT` permits a page the thread's mapping makes
///        read-only.
///
/// The bytes are copied in from the caller to the CPU's syscall scratch
/// buffer (`syscall::scratch`) first, then written under the target space's
/// page-table lock, all or nothing. Every successful write then synchronises
/// instruction fetch on every CPU before the call returns (`mm::icache`): a
/// written page is executable in the target, or, when writable there, its
/// frame may be mapped executable elsewhere, which no leaf of the target
/// shows. Returns 0.
///
/// # Errors
/// As in core/kernel/docs/syscalls.md § `SYS_THREAD_WRITE_MEM` (61), and a
/// [`RestartableError::Faulted`] copy from the buffer, which re-executes the
/// whole call on the caller's resume.
#[cfg(not(test))]
pub fn sys_thread_write_mem(tf: UserFrame) -> Result<u64, RestartableError>
{
    use crate::mm::address_space::{TextWrite, UserCopy};

    let (target, buf) = thread_mem_args(tf)?;
    let flags = tf.arg(4);
    if flags & !syscall::THREAD_MEM_TEXT != 0
    {
        return Err(SyscallError::InvalidArgument.into());
    }
    let text = if flags & syscall::THREAD_MEM_TEXT != 0
    {
        TextWrite::Permitted
    }
    else
    {
        TextWrite::Refused
    };
    // SAFETY: a syscall handler, which holds `staged` only until it returns
    // and neither parks nor yields meanwhile (a faulted user copy returns,
    // and the call is re-executed from its start).
    let stage = unsafe { super::scratch::thread_mem() };
    // `thread_mem_args` bounds the length by the buffer's size.
    let staged = stage
        .get_mut(..buf.size())
        .ok_or(SyscallError::InvalidArgument)?;
    // Copy in before the target is touched, so a fault re-executes a call
    // that has changed nothing.
    // SAFETY: syscall context; no lock is held.
    unsafe { crate::uaccess::copy_from_caller(&mut *staged, buf)? };
    {
        let pin = AspacePin::of_thread(tf.arg(0))?;
        // SAFETY: pin keeps the space allocated; no lock is held.
        unsafe {
            pin.aspace().copy_user_bytes(
                target,
                UserCopy::Write {
                    src: &*staged,
                    text,
                },
            )
        }?;
    }
    // The pin and pt_lock are released: the sync waits for every hart.
    crate::mm::icache::sync_user_code();
    Ok(0)
}

/// `SYS_THREAD_LIST_PAGES` (67): list the mapped user pages of a thread's
/// address space as runs of pages of one protection.
///
/// arg0 = Thread cap index (must have CONTROL).
/// arg1 = Page-aligned VA to list from, at most the top of the user half.
/// arg2 = Run buffer (caller's user VA), `arg3` `syscall::PageRun`s.
/// arg3 = Most runs to write, `1..=MAX_PAGE_RUNS`.
///
/// The thread need not be held. The runs are built in the CPU's syscall
/// scratch buffer (`syscall::scratch`) under the target space's page-table
/// lock (`AddressSpace::list_pages`), then copied out. Returns the runs
/// written, and in the secondary return register the first VA not listed:
/// the top of the user half once the listing reached it.
///
/// # Errors
/// As in core/kernel/docs/syscalls.md § `SYS_THREAD_LIST_PAGES` (67), and a
/// [`RestartableError::Faulted`] copy to the buffer, which re-executes the
/// whole call on the caller's resume.
#[cfg(not(test))]
pub fn sys_thread_list_pages(tf: UserFrame) -> Result<u64, RestartableError>
{
    use crate::mm::address_space::PageRuns;
    use syscall::{MAX_PAGE_RUNS, PageRun};

    let start = tf.arg(1);
    let buf = tf.arg(2);
    let max = tf.arg(3);
    if max == 0 || max > MAX_PAGE_RUNS
    {
        return Err(SyscallError::InvalidArgument.into());
    }
    // The count is clamped as data, so on a path past a mispredicted refusal
    // the runs are staged within the scratch buffer (core/kernel/docs/
    // capability-internals.md § Speculative-Execution Hardening).
    let max = crate::arch::nospec::mask_index_u64(max, MAX_PAGE_RUNS + 1);
    // MAX_PAGE_RUNS runs fit the staging bytes (an abi assertion).
    let bytes = usize::try_from(max)
        .ok()
        .and_then(|max| max.checked_mul(core::mem::size_of::<PageRun>()))
        .ok_or(SyscallError::InvalidArgument)?;
    let top = crate::mm::user_va_top();
    // The start names where a walk begins, not a buffer: any address up to the
    // top, with no floor, so no UserSpan.
    if !start.is_multiple_of(crate::mm::PAGE_SIZE as u64) || start > top
    {
        return Err(SyscallError::InvalidAddress.into());
    }
    let buf = UserSpan::new(buf, bytes)?;
    // The span is clamped to the user half as data: the walk reads the
    // target's page tables in software, so on a path past a mispredicted
    // refusal it walks the empty span at 0, never the kernel half of the root
    // (core/kernel/docs/capability-internals.md § Speculative-Execution
    // Hardening). Architecturally the span is [start, top).
    let (start, span) = crate::arch::nospec::mask_span_u64(start, top.wrapping_sub(start), top);
    // SAFETY: a syscall handler, which holds `staged` only until it returns
    // and neither parks nor yields meanwhile (a faulted user copy returns,
    // and the call is re-executed from its start).
    let stage = unsafe { super::scratch::thread_mem() };
    let staged = stage
        .get_mut(..bytes)
        .ok_or(SyscallError::InvalidArgument)?;
    let (count, resume) = {
        let pin = AspacePin::of_thread(tf.arg(0))?;
        let mut runs = PageRuns::new(&mut *staged);
        // SAFETY: start is page-aligned and [start, start + span) lies in the
        // user half (checked and clamped above); no lock is held.
        let resume = unsafe {
            pin.aspace()
                .list_pages(start, start.wrapping_add(span), &mut runs)
        };
        (runs.finish(), resume)
    };
    // At most `max` runs, so the bytes fit `staged`.
    let written = count.saturating_mul(core::mem::size_of::<PageRun>());
    // Nothing before this copy changed anything visible outside the call,
    // so a fault re-executes it from the start; the secondary return
    // register, an argument register, is written only after it.
    let runs = staged.get(..written).ok_or(SyscallError::InvalidArgument)?;
    let dst = buf.part(0, written).ok_or(SyscallError::InvalidAddress)?;
    // SAFETY: syscall context; no lock is held.
    unsafe { crate::uaccess::copy_to_caller(dst, runs)? };
    tf.set_ipc_return(count as u64, resume);
    Ok(count as u64)
}

/// `SYS_THREAD_READ_REGS` (39): copy a window of the register state of a held
/// or blocked thread.
///
/// arg0 = Thread cap index (must have OBSERVE).
/// arg1 = Byte offset into the state's image.
/// arg2 = Destination buffer (caller's user VA).
/// arg3 = Byte count, `1..=MAX_THREAD_MEM_COPY`.
///
/// The image is the thread's `TrapFrame`, on x86-64 with its `fs_base` word
/// the TLS base from the saved switch state, then its extended-state save
/// area, which every switch-out writes. The thread must be `Stopped` by a hold
/// of its address space and descheduled, or `Blocked` in any IPC state
/// (`sched::with_held_frame`, a read). The window is staged in the CPU's
/// syscall scratch buffer under the thread's `sched_lock`, then copied out.
/// The frame of a thread blocked in a syscall is the one its syscall entry
/// built, whose result registers the syscall's return has not yet written.
///
/// Returns the bytes copied, 0 for an offset at or past the image's end; in
/// the second return register the image's size; and in the third the state the
/// thread was held in (`THREAD_REGS_STOPPED`, `THREAD_REGS_FAULT`,
/// `THREAD_REGS_SYSCALL`), which the same `sched_lock` hold as the copy
/// decides.
///
/// # Errors
/// As in core/kernel/docs/syscalls.md § `SYS_THREAD_READ_REGS` (39), and a
/// [`RestartableError::Faulted`] copy to the buffer, which re-executes the
/// whole call on the caller's resume.
#[cfg(not(test))]
pub fn sys_thread_read_regs(tf: UserFrame) -> Result<u64, RestartableError>
{
    use crate::arch::current::trap_frame::TrapFrame as ArchTF;
    use crate::cap::slot::ThreadRights;
    use crate::sched::thread_slot::{extended_bytes, image_window};
    use crate::sched::{FrameAccess, FrameHold};
    use core::mem::{MaybeUninit, size_of};

    let offset = tf.arg(1);
    let buf = tf.arg(2);
    let Ok(len) = usize::try_from(tf.arg(3))
    else
    {
        return Err(SyscallError::InvalidArgument.into());
    };
    if len == 0 || len > syscall::MAX_THREAD_MEM_COPY
    {
        return Err(SyscallError::InvalidArgument.into());
    }
    let buf = UserSpan::new(buf, len)?;
    // The length is clamped as data, so on a path past a mispredicted refusal
    // the copy stays within the scratch buffer (core/kernel/docs/
    // capability-internals.md § Speculative-Execution Hardening).
    let len = crate::arch::nospec::mask_index(len, syscall::MAX_THREAD_MEM_COPY + 1);

    // SAFETY: current_tcb() returns the current thread; syscall context.
    let caller_tcb = unsafe { super::current_tcb() };
    if caller_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability.into());
    }
    // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
    let cspace = unsafe { (*caller_tcb).cspace };
    // SAFETY: cspace is the caller's; no lock is held.
    let (_pin, target) = unsafe { thread_with_rights(cspace, tf.arg(0), ThreadRights::OBSERVE) }?;

    let window = image_window(offset, len, size_of::<ArchTF>() as u64, extended_bytes());
    let copied = window.frame.1.saturating_add(window.area.1);
    // SAFETY: a syscall handler, which holds `staged` only until it returns
    // and neither parks nor yields meanwhile (a faulted user copy returns,
    // and the call is re-executed from its start).
    let stage = unsafe { super::scratch::thread_mem() };
    // copied <= len <= the buffer's size.
    let staged = stage
        .get_mut(..copied)
        .ok_or(SyscallError::InvalidArgument)?;
    let (head, tail) = staged
        .split_at_mut_checked(window.frame.1)
        .ok_or(SyscallError::InvalidArgument)?;
    let take = |frame: *mut ArchTF, hold: FrameHold| {
        // SAFETY: target is a valid TCB while `_pin` pins its object; the area
        // pointer is set at thread creation and never changes.
        let area = unsafe { (*target).extended.area };
        if frame.is_null() || area.is_null()
        {
            return None;
        }
        let mut regs: MaybeUninit<ArchTF> = MaybeUninit::uninit();
        // SAFETY: frame is the target's non-null trap_frame, a readable
        // ArchTF that nothing writes while the thread is held still.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.cast_const(), regs.as_mut_ptr(), 1);
        };
        // SAFETY: regs was written whole just above.
        let regs = unsafe { regs.assume_init_mut() };
        // SAFETY: target is valid, and the hold keeps the thread off every CPU
        // with its last switch save published, so its saved state does not
        // change under the read.
        regs.report_tls_base(unsafe { &(*target).saved_state });
        let src = core::ptr::from_ref(regs)
            .cast::<u8>()
            .wrapping_add(window.frame.0);
        // SAFETY: the frame's part of the window lies inside the ArchTF
        // (image_window), and head is as many writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(src, head.as_mut_ptr(), head.len()) };
        let src = area.wrapping_add(window.area.0).cast_const();
        // SAFETY: the area's part of the window lies inside the save area
        // (image_window), whose last switch-out save is published and which
        // no CPU saves into or restores from while the thread is held still;
        // tail is as many writable bytes.
        unsafe { core::ptr::copy_nonoverlapping(src, tail.as_mut_ptr(), tail.len()) };
        Some(hold)
    };
    // SAFETY: target is valid and no lock is held; the closure only copies
    // kernel memory, which cannot fault.
    let hold = unsafe { crate::sched::with_held_frame(target, FrameAccess::Read, take) }
        .flatten()
        .ok_or(SyscallError::InvalidState)?;
    let held_as = match hold
    {
        FrameHold::Stopped => syscall::THREAD_REGS_STOPPED,
        FrameHold::Fault => syscall::THREAD_REGS_FAULT,
        FrameHold::Syscall => syscall::THREAD_REGS_SYSCALL,
        // A read admits no `Created` thread (`sched::with_held_frame`).
        FrameHold::Created => return Err(SyscallError::InvalidState.into()),
    };

    // Nothing before this copy changed anything visible outside the call, so
    // a fault re-executes it from the start; the other return registers,
    // argument registers, are written only after it.
    let dst = buf.part(0, copied).ok_or(SyscallError::InvalidAddress)?;
    // SAFETY: syscall context; no lock is held.
    unsafe { crate::uaccess::copy_to_caller(dst, staged)? };
    tf.set_ipc_return_with_badge(copied as u64, window.size, held_as);
    Ok(copied as u64)
}

/// `SYS_THREAD_WRITE_REGS` (40): write the registers of a thread that has not
/// started, or of one in a fault or an upcall delivery.
///
/// arg0 = Thread cap index (must have CONTROL).
/// arg1 = Pointer to register-file buffer in caller's address space.
/// arg2 = Size of the buffer in bytes.
///
/// The thread must be `Created`, whose first entry to user mode the file then
/// gives, or awaiting a fault handler's reply
/// (`docs/fault-handling.md` § Modifying the faulting thread;
/// `sched::with_held_frame`, a write). A thread blocked in a syscall is
/// refused, since the syscall's return still writes its frame. The kernel
/// sanitizes the file per architecture (`core/kernel/docs/arch-interface.md`
/// § `trap_frame`) before writing it. Returns 0 on success.
///
/// # Errors
/// - `InvalidCapability`: no current thread, or arg0 names no Thread cap.
/// - `InsufficientRights`: the cap lacks CONTROL.
/// - `InvalidState`: the thread is neither `Created` nor fault-blocked.
/// - `InvalidArgument`: the buffer is too small or null, or the file carries
///   illegal register values.
/// - `InvalidAddress`: the buffer lies outside the user range or is not
///   readable.
/// - A [`RestartableError::Faulted`] copy, handled as for
///   [`sys_thread_read_regs`].
#[cfg(not(test))]
pub fn sys_thread_write_regs(tf: UserFrame) -> Result<u64, RestartableError>
{
    use crate::arch::current::context::seed_tls_base;
    use crate::arch::current::trap_frame::TrapFrame as ArchTF;
    use crate::sched::{FrameAccess, FrameHold};
    use core::mem::{MaybeUninit, size_of};

    let buf_ptr = tf.arg(1);
    let buf_size = tf.arg(2) as usize;

    // SAFETY: current_tcb() returns current thread; interrupt context ensures it is set.
    let caller_tcb = unsafe { super::current_tcb() };
    if caller_tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability.into());
    }
    // SAFETY: caller_tcb validated non-null; cspace set at thread creation.
    let cspace = unsafe { (*caller_tcb).cspace };
    // SAFETY: cspace is the caller's; no lock is held.
    let (_pin, target) = unsafe { control_thread(cspace, tf.arg(0)) }?;

    let copy_size = size_of::<ArchTF>();
    if buf_size < copy_size || buf_ptr == 0
    {
        return Err(SyscallError::InvalidArgument.into());
    }
    let buf = UserSpan::new(buf_ptr, copy_size)?;

    // Copy from user into a stack-local TrapFrame, then validate. Never write
    // directly to the target's trap_frame before validation. The copy is
    // fault-recovered: an unbacked source reaches the dispatcher as a
    // restartable fault, and the target is untouched until after the copy.
    let mut tmp: MaybeUninit<ArchTF> = MaybeUninit::zeroed();
    // SAFETY: tmp's copy_size bytes are zeroed, and the slice, which ends with
    // the copy, is the only reference to them.
    let image =
        unsafe { core::slice::from_raw_parts_mut(tmp.as_mut_ptr().cast::<u8>(), copy_size) };
    crate::uaccess::copy_from_user_restartable(image, buf)?;

    // SAFETY: tmp was zero-initialized, so every byte is a valid bit pattern for
    // ArchTF regardless of how much copy_from_user wrote before any fault.
    let mut regs = unsafe { tmp.assume_init() };

    // Architecture-specific register safety validation.
    validate_write_regs(&mut regs)?;

    // The first frame of a `Created` thread lies just below its kernel stack
    // top, where the trampoline's stack does not reach
    // (`sys_cap_create_thread`). A stack top lies in the kernel half, far above
    // one frame, so the subtraction cannot wrap.
    // SAFETY: target is a valid TCB; kernel_stack_top is set at creation and
    // never changes.
    let first = unsafe { (*target).kernel_stack_top }.wrapping_sub(copy_size as u64) as *mut ArchTF;

    // Write the validated TrapFrame into the target while it is held still
    // under its sched_lock, so the write never races a start, or the target's
    // own trap entry or return.
    let write_frame = |frame: *mut ArchTF, hold: FrameHold| {
        let dst = if hold == FrameHold::Created
        {
            first
        }
        else
        {
            frame
        };
        if dst.is_null()
        {
            return false;
        }
        // The first switch-in takes the TLS base from the saved switch state on
        // x86-64, as every later one does; on riscv64 the frame's `tp` is it.
        // SAFETY: target is valid and held still under its sched_lock, so no
        // switch reads or writes its saved state meanwhile.
        seed_tls_base(unsafe { &mut (*target).saved_state }, regs.tls_base());
        // SAFETY: dst is the target's frame, or the frame-sized slot below its
        // kernel stack top, which nothing else reaches while it is held still.
        unsafe { dst.write(regs) };
        // The frame is found through trap_frame by the first switch-in and,
        // non-null, admits the start.
        // SAFETY: target is a valid TCB; trap_frame is atomic.
        unsafe { &(*target).trap_frame }.store(dst, core::sync::atomic::Ordering::Relaxed);
        true
    };
    // SAFETY: target is a valid TCB and no lock is held; the closure only
    // writes kernel memory, which cannot fault.
    match unsafe { crate::sched::with_held_frame(target, FrameAccess::Write, write_frame) }
    {
        Some(true) => Ok(0),
        Some(false) | None => Err(SyscallError::InvalidState.into()),
    }
}

/// Validate and sanitize a user-supplied `TrapFrame` before writing it into a
/// thread, per architecture (`core/kernel/docs/arch-interface.md` § `trap_frame`
/// — `arch::current::trap_frame`); RISC-V replaces the supplied `sstatus`.
///
/// Mutates `regs` in place to force safe segment/flag values.
///
/// # Adding new checks
/// Add per-field validation in the per-arch `TrapFrame::sanitize_for_user_resume`
/// implementations (`core/kernel/src/arch/<target>/trap_frame.rs`). Use
/// `InvalidArgument` for bad user data (not a kernel invariant violation).
#[cfg(not(test))]
fn validate_write_regs(
    regs: &mut crate::arch::current::trap_frame::TrapFrame,
) -> Result<(), SyscallError>
{
    regs.sanitize_for_user_resume()
        .map_err(|()| SyscallError::InvalidArgument)
}

// Test stubs.
#[cfg(test)]
pub fn sys_thread_start(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_thread_set_priority(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_thread_set_affinity(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_thread_read_regs(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_thread_write_regs(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_thread_read_mem(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_thread_write_mem(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}

#[cfg(test)]
pub fn sys_thread_list_pages(_tf: &mut TrapFrame) -> Result<u64, SyscallError>
{
    Err(SyscallError::NotSupported)
}
