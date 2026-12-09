// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/ipc.rs

//! IPC syscall handlers.
//!
//! Every handler except `sys_ipc_reply` (which acts on the caller binding in
//! `reply_tcb`) looks up the target capability in the current thread's `CSpace`,
//! calls the corresponding IPC kernel function, and enqueues/dequeues threads
//! via the scheduler as needed.
//!
//! Data words (up to `MSG_DATA_WORDS_MAX`) travel in the message registers
//! MR0..MR5 of the sending and the receiving thread's own frames when a
//! message has at most `MSG_REGS_DATA_MAX` of them, and are otherwise read
//! from / written to the per-thread IPC buffer page registered via
//! `SYS_IPC_BUFFER_SET` ([`read_data_words`], [`deliver_data_words`]).
//!
//! Capability transfer: up to `MSG_CAP_SLOTS_MAX` capabilities move with a
//! message, all-or-nothing; a refused transfer does not block delivery (see
//! `transfer_caps` for the protocol and the degradation semantics).

#[cfg(not(test))]
use super::UserFrame;
#[cfg(not(test))]
use syscall::SyscallError;

#[cfg(not(test))]
use super::{current_tcb, lookup_cap};
#[cfg(not(test))]
use crate::arch::nospec;
#[cfg(not(test))]
use crate::cap::CSpace;
#[cfg(not(test))]
use crate::cap::slot::{CapTag, EpRights, EqRights, NtfRights, WsRights};
#[cfg(not(test))]
use crate::ipc::message::Message;
#[cfg(not(test))]
use syscall::{MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX, MSG_REGS_DATA_MAX};

// ── IPC buffer helpers ────────────────────────────────────────────────────────

/// Byte offset in the IPC buffer of the capability handles a sender places
/// (word [`syscall::MSG_CAP_HANDLES_WORD`] on).
#[cfg(not(test))]
const CAP_HANDLES_OFFSET: u64 =
    (syscall::MSG_CAP_HANDLES_WORD * core::mem::size_of::<u64>()) as u64;

/// Byte offset in the IPC buffer of the capability results a delivery writes
/// (word `MSG_DATA_WORDS_MAX` on).
#[cfg(not(test))]
const CAP_RESULTS_OFFSET: u64 = (MSG_DATA_WORDS_MAX * core::mem::size_of::<u64>()) as u64;

/// The first `count` entries of `items`, or all of them when `count` exceeds
/// their number: the clamp a message's data and capability counts take to
/// `MSG_DATA_WORDS_MAX` and `MSG_CAP_SLOTS_MAX`.
#[cfg(not(test))]
fn leading<T>(items: &[T], count: usize) -> &[T]
{
    items.get(..count).unwrap_or(items)
}

/// Read the thread's leading IPC buffer data words into `dst`, one per word
/// of `dst`.
///
/// Returns `Err(InvalidArgument)` if the buffer is not registered, or
/// `Err(InvalidAddress)` if the buffer is unmapped at copy time.
///
/// # Safety
/// `buf` must be a user-mode IPC buffer VA or 0. The read goes through
/// `copy_from_user`, so an unmapped span is recovered as `InvalidAddress`
/// rather than faulting the kernel.
#[cfg(not(test))]
unsafe fn read_ipc_buf(buf: u64, dst: &mut [u64]) -> Result<(), SyscallError>
{
    if buf == 0
    {
        return Err(SyscallError::InvalidArgument);
    }
    let bytes = core::mem::size_of_val(dst);
    // Read the words from the user IPC buffer with fault recovery: a buffer
    // unmapped after SYS_IPC_BUFFER_SET returns InvalidAddress instead of
    // faulting the kernel. A message's words (at most MSG_DATA_WORDS_MAX) lie
    // inside the page.
    // SAFETY: dst is valid for its own size, `bytes`; buf is the user source
    //         span (non-zero per the check above; page-aligned and in the user
    //         half per SYS_IPC_BUFFER_SET).
    unsafe {
        crate::uaccess::copy_from_user(dst.as_mut_ptr().cast::<u8>(), buf, bytes)?;
    }
    Ok(())
}

/// Write the data words `words` to the thread's IPC buffer.
///
/// Silently skips if the buffer is not registered (caller may not want data) and
/// silently tolerates a faulting (unmapped) buffer — see the body for why a fault
/// here is swallowed rather than propagated.
///
/// # Safety
/// `buf` must be a user-mode IPC buffer VA or 0. The write goes through
/// `copy_to_user`, so an unmapped span is recovered rather than faulting the
/// kernel.
#[cfg(not(test))]
unsafe fn write_ipc_buf(buf: u64, words: &[u64])
{
    if buf == 0 || words.is_empty()
    {
        return;
    }
    // Write the words (at most MSG_DATA_WORDS_MAX, inside the page) to the user
    // IPC buffer with fault recovery. A fault (the owner unmapped its own buffer) is
    // swallowed rather than propagated: this runs during reply delivery in the
    // owner's address space where the IPC has already committed, so the only
    // consequence is that the owner reads stale words from a buffer it broke —
    // never a kernel panic.
    // SAFETY: words is valid for its own size; buf is the user destination
    //         span.
    unsafe {
        let _ = crate::uaccess::copy_to_user(
            buf,
            words.as_ptr().cast::<u8>(),
            core::mem::size_of_val(words),
        );
    }
}

/// Read a message's data words into `dst`, one per word of `dst`, by the
/// transport their count selects (`syscall::MSG_REGS_DATA_MAX`): from the
/// sender's message registers in `tf` when the count is at most
/// `MSG_REGS_DATA_MAX`, a read of the thread's own frame that cannot fault,
/// and otherwise from its IPC buffer `buf`, whose data words a register
/// message never touches.
///
/// # Errors
/// `read_ipc_buf`'s, for a message the buffer carries.
///
/// # Safety
/// `tf` must be the sending thread's own frame, and `buf` its IPC buffer VA
/// or 0, as for [`read_ipc_buf`].
#[cfg(not(test))]
unsafe fn read_data_words(tf: UserFrame, buf: u64, dst: &mut [u64]) -> Result<(), SyscallError>
{
    if dst.len() <= MSG_REGS_DATA_MAX
    {
        let regs = tf.msg_regs();
        for (word, &reg) in dst.iter_mut().zip(&regs)
        {
            *word = reg;
        }
        return Ok(());
    }
    // SAFETY: buf is the sender's IPC buffer VA or 0 (caller contract).
    unsafe { read_ipc_buf(buf, dst) }
}

/// Deliver a message's data words `data` to the receiving thread, by the
/// transport their count selects: into its message registers in `tf` when
/// the count is at most `MSG_REGS_DATA_MAX`, leaving its IPC buffer's data
/// words untouched, and otherwise into its IPC buffer `buf`, leaving its
/// message registers as they were.
///
/// # Safety
/// `tf` must be the receiving thread's own frame, running in its own address
/// space, and `buf` its IPC buffer VA or 0, as for [`write_ipc_buf`].
#[cfg(not(test))]
unsafe fn deliver_data_words(tf: UserFrame, buf: u64, data: &[u64])
{
    if data.len() <= MSG_REGS_DATA_MAX
    {
        tf.set_msg_regs(data);
    }
    else
    {
        // SAFETY: buf is the receiver's IPC buffer VA or 0 (caller contract).
        unsafe { write_ipc_buf(buf, data) };
    }
}

/// Read the `count` capability handles a sender placed in its IPC buffer's cap
/// block (word [`syscall::MSG_CAP_HANDLES_WORD`] on, one full handle per word).
///
/// The handles are copied once into kernel memory, so every later check and
/// the transfer itself act on this copy, never on a re-read of the page.
///
/// Returns `Err(InvalidArgument)` if the buffer is not registered, or
/// `Err(InvalidAddress)` if it is unmapped at copy time.
///
/// # Safety
/// `buf` must be a user-mode IPC buffer VA or 0, as for [`read_ipc_buf`].
#[cfg(not(test))]
unsafe fn read_cap_handles(buf: u64, count: usize)
-> Result<[u64; MSG_CAP_SLOTS_MAX], SyscallError>
{
    if buf == 0
    {
        return Err(SyscallError::InvalidArgument);
    }
    let mut handles = [0u64; MSG_CAP_SLOTS_MAX];
    let bytes = core::mem::size_of_val(leading(handles.as_slice(), count));
    // The registered buffer is a page-aligned user-half page, so the cap block's
    // address cannot overflow; the check refuses one that would rather than wrap.
    let src = buf
        .checked_add(CAP_HANDLES_OFFSET)
        .ok_or(SyscallError::InvalidAddress)?;
    // SAFETY: `bytes` is the size of a prefix of handles, so handles is valid
    //         for it; src is the user span inside the registered IPC buffer page
    //         (non-zero per the check above; the abi const assert keeps the cap
    //         block inside the page), read with fault recovery.
    unsafe {
        crate::uaccess::copy_from_user(handles.as_mut_ptr().cast::<u8>(), src, bytes)?;
    }
    Ok(handles)
}

/// Write the delivered capability handles `handles` to the receiver's IPC
/// buffer.
///
/// Layout starting at word `MSG_DATA_WORDS_MAX`:
/// ```text
/// word[MSG_DATA_WORDS_MAX + 0] = cap_count as u64
/// word[MSG_DATA_WORDS_MAX + 1] = handle[0]
/// word[MSG_DATA_WORDS_MAX + 2] = handle[1]
/// ...
/// ```
///
/// Silently skips if `buf == 0`, and when no capability was delivered: the
/// delivered count word in the return registers
/// (`syscall::ipc_delivered_counts`) carries the capability count, so a
/// receiver reads the block only when that count is non-zero, and a capless
/// delivery touches no IPC buffer line. Matches the layout `shared/ipc` reads.
///
/// # Safety
/// `buf` must be a valid, mapped IPC buffer page VA, or 0.
#[cfg(not(test))]
unsafe fn write_cap_results(buf: u64, handles: &[u64])
{
    if buf == 0 || handles.is_empty()
    {
        return;
    }
    let handles = leading(handles, MSG_CAP_SLOTS_MAX);
    // Assemble the result block [cap_count, handle0, handle1, ...] in a
    // kernel buffer, then copy it to the user IPC buffer at word offset
    // MSG_DATA_WORDS_MAX.
    let mut block = [0u64; MSG_CAP_SLOTS_MAX + 1];
    let [count_word, handle_words @ ..] = &mut block;
    *count_word = handles.len() as u64;
    for (word, &handle) in handle_words.iter_mut().zip(handles)
    {
        *word = handle;
    }
    // The count word and the handles after it; at most the whole block.
    let used = block.get(..=handles.len()).unwrap_or(&block);
    // The registered buffer is a page-aligned user-half page, so the result
    // block's address cannot overflow; one that would is skipped like an
    // unregistered buffer.
    let Some(dst) = buf.checked_add(CAP_RESULTS_OFFSET)
    else
    {
        return;
    };
    // SAFETY: used is a prefix of block, valid for its own size; the IPC buffer
    //         is page-sized, far larger than MSG_DATA_WORDS_MAX + 1 +
    //         MSG_CAP_SLOTS_MAX words. A fault is swallowed (see write_ipc_buf)
    //         rather than panicking.
    unsafe {
        let _ = crate::uaccess::copy_to_user(
            dst,
            used.as_ptr().cast::<u8>(),
            core::mem::size_of_val(used),
        );
    }
}

// ── Capability transfer ───────────────────────────────────────────────────────

/// Validate a set of transfer source slots: distinct, non-null, and not
/// pinned by an in-flight revoke, move, IPC capability transfer, or range split. With the
/// reference-ceiling check
/// ([`check_transfer_ref_limits`](crate::cap::transfer::check_transfer_ref_limits)),
/// the predicate for every cap-transfer direction — `sys_ipc_call`'s and
/// `deposit_reply`'s fail-fast rejects on the running thread's own `CSpace`
/// ([`prevalidate_sender_caps`]), and `transfer_caps`' validation under the
/// locks it moves under. A refusal detected only after a caller has blocked
/// degrades to zero-cap delivery without notifying the sender, which is why
/// the call path must run both before parking.
#[cfg(not(test))]
fn prevalidate_transfer_slots(cs: &CSpace, handles: &[u64]) -> Result<(), SyscallError>
{
    for (i, &handle) in handles.iter().enumerate()
    {
        let idx = syscall::cap_handle_index(handle);
        // Distinctness is by decoded index: two handles naming the same
        // slot are a repeat regardless of their generation bits.
        if handles
            .iter()
            .take(i)
            .any(|&h| syscall::cap_handle_index(h) == idx)
        {
            return Err(SyscallError::InvalidArgument);
        }
        let slot = cs.slot(idx).ok_or(SyscallError::InvalidCapability)?;
        if slot.tag() == CapTag::Null
        {
            return Err(SyscallError::InvalidCapability);
        }
        // Stale handle to a recycled slot: the wire carries the sender's
        // generation, so a transfer that would otherwise move the slot's
        // current occupant fails closed instead (#349).
        if slot.generation() != syscall::cap_handle_gen(handle)
        {
            return Err(SyscallError::InvalidCapability);
        }
        if slot.pinned()
        {
            return Err(SyscallError::InvalidState);
        }
    }
    Ok(())
}

/// The fail-fast checks a sender's caps pass before it blocks or its reply
/// commits, both under `cs`'s lock: [`prevalidate_transfer_slots`], then the
/// reference ceiling of each cap's object
/// ([`check_transfer_ref_limits`](crate::cap::transfer::check_transfer_ref_limits)).
/// The checks are advisory, since the derivation lock is not held (the
/// in-flight pin can change before the transfer); `transfer_caps` repeats both
/// under the locks it moves under.
///
/// # Safety
///
/// `cs` must be the running thread's bound, live `CSpace`; no `CSpace` lock
/// may be held by the caller.
#[cfg(not(test))]
unsafe fn prevalidate_sender_caps(cs: *mut CSpace, handles: &[u64]) -> Result<(), SyscallError>
{
    // SAFETY: caller contract: cs is the running thread's live CSpace.
    let lock = unsafe { &(*cs).lock };
    // SAFETY: lock_raw pairs with the unlock_raw below.
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: caller contract: cs is live.
    let cs_ref = unsafe { &*cs };
    let r = prevalidate_transfer_slots(cs_ref, handles).and_then(|()| {
        // SAFETY: caller contract: cs is live.
        let cs_ref = unsafe { &*cs };
        // SAFETY: the CSpace lock is held, so the slots validated above stay
        // occupied, and each occupied slot's object live, for the ceiling
        // check, which re-resolves every slot under the same hold.
        unsafe { crate::cap::transfer::check_transfer_ref_limits(cs_ref, handles) }
    });
    // SAFETY: caller contract: cs is live.
    let lock = unsafe { &(*cs).lock };
    // SAFETY: paired with the lock_raw above.
    unsafe { lock.unlock_raw(saved) };
    r
}

/// Move the caps named by `src_handles[..cap_count]` from the `CSpace` that
/// `src` names to the one `dst` names.
///
/// All-or-nothing at the start: if either `CSpace` is gone, any slot is
/// null/invalid, repeated within the same message, pinned by an in-flight
/// revoke, move, IPC capability transfer, or range split (`CapabilitySlot::pinned`), names
/// an object whose reference count is at `REF_COUNT_LIMIT` (`QuotaExceeded`),
/// or the destination is full (`pre_allocate` fails), returns an error and no
/// caps are transferred.
/// Validation, destination pre-allocation, and the first batch of every
/// move run under one `DERIVATION_LOCK` hold with both `CSpace`s resolved
/// through the registry from the identities the caller copied out of each
/// thread while it was live; moves that need further batches are driven by
/// `move_cap_drive` after the locks drop. Registry resolution, batching, and
/// the handle each degraded move delivers follow
/// core/kernel/docs/capability-internals.md § Capability Transfer in IPC and
/// § Move.
///
/// No thread is read here: a sender a receive bound can be woken by a
/// canceller and freed once the receive drops `ep.lock`, so its identity is
/// taken under that lock (`BoundSender`).
///
/// On success, writes the destination cap handles to `dst_handles_out` and
/// returns the number of caps transferred. The caller is responsible for
/// writing the results to the appropriate IPC buffer.
///
/// # Safety
/// Syscall context with interrupts disabled and no lock held: the locks are
/// taken here, and a completed move's freed source reference is dropped
/// through `release_moved_object`, whose contract excludes every lock it
/// names.
#[cfg(not(test))]
unsafe fn transfer_caps(
    src: crate::cap::CSpaceIdentity,
    src_handles: &[u64],
    dst: crate::cap::CSpaceIdentity,
    dst_handles_out: &mut [u64; MSG_CAP_SLOTS_MAX],
) -> Result<usize, SyscallError>
{
    use crate::cap::transfer::{
        CapMove, DestRef, MoveStep, Placement, move_cap_begin, move_cap_drive, release_moved_object,
    };

    let src_handles = leading(src_handles, MSG_CAP_SLOTS_MAX);
    let cap_count = src_handles.len();
    if cap_count == 0
    {
        return Ok(0);
    }

    crate::cap::DERIVATION_LOCK.write_lock();

    let (Some(src_cspace), Some(dst_cspace)) = (src.lookup(), dst.lookup())
    else
    {
        crate::cap::DERIVATION_LOCK.write_unlock();
        return Err(SyscallError::InvalidCapability);
    };

    // Lock both CSpaces in pointer address order to prevent deadlock when two
    // threads transfer caps between the same pair of CSpaces concurrently.
    // SAFETY: both CSpace pointers registry-resolved under the lock;
    // released via unlock_cspace_pair with the same argument order.
    let (saved1, saved2) = unsafe { crate::cap::lock_cspace_pair(src_cspace, dst_cspace) };

    // Validate under the locks — the handles carry the sender's generation,
    // so a stale, recycled handle is rejected rather than transmitting the
    // slot's current occupant (#349) — then pre-allocate the destination
    // slots so no move can run out of slots mid-message, and check every
    // object's reference ceiling so no move refuses its destination's
    // reference. Failing here keeps the all-or-nothing contract (nothing has
    // moved yet) and the per-move failure branch below genuinely unreachable.
    // SAFETY: src_cspace is registry-resolved under DERIVATION_LOCK, so live.
    let src_ref = unsafe { &*src_cspace };
    let prepared = prevalidate_transfer_slots(src_ref, src_handles)
        .and_then(|()| {
            // SAFETY: src_cspace is registry-resolved under DERIVATION_LOCK,
            // so live.
            let src_ref = unsafe { &*src_cspace };
            // SAFETY: src_cspace's lock is held (lock_cspace_pair above).
            unsafe { crate::cap::transfer::check_transfer_ref_limits(src_ref, src_handles) }
        })
        .and_then(|()| {
            // SAFETY: dst_cspace is registry-resolved under DERIVATION_LOCK,
            // so live, and its held lock serialises its slots.
            unsafe { (*dst_cspace).pre_allocate(cap_count) }.map_err(SyscallError::from)
        });
    if let Err(e) = prepared
    {
        // SAFETY: saved1 and saved2 came from the lock_cspace_pair call above.
        unsafe { crate::cap::unlock_cspace_pair(src_cspace, dst_cspace, saved1, saved2) };
        crate::cap::DERIVATION_LOCK.write_unlock();
        return Err(e);
    }

    let mut pending: [Option<CapMove>; MSG_CAP_SLOTS_MAX] = [None; MSG_CAP_SLOTS_MAX];
    let mut releases: [Option<core::ptr::NonNull<crate::cap::object::KernelObjectHeader>>;
        MSG_CAP_SLOTS_MAX] = [None; MSG_CAP_SLOTS_MAX];
    // `src_handles` holds at most MSG_CAP_SLOTS_MAX handles, so each has its
    // entry in the three per-cap arrays.
    let per_cap = dst_handles_out
        .iter_mut()
        .zip(releases.iter_mut())
        .zip(pending.iter_mut());
    for (&src_handle, ((out, release_entry), pending_entry)) in src_handles.iter().zip(per_cap)
    {
        // SAFETY: DERIVATION_LOCK and both CSpace locks held; pointers valid.
        match unsafe {
            move_cap_begin(
                src_cspace,
                src_handle,
                dst_cspace,
                Placement::IpcTransfer,
                DestRef::Prechecked,
            )
        }
        {
            Ok(MoveStep::Done { handle, release }) =>
            {
                *out = handle;
                *release_entry = release;
            }
            Ok(MoveStep::Pending(mv)) =>
            {
                *out = mv.handle();
                *pending_entry = Some(mv);
            }
            Ok(MoveStep::Lost(_) | MoveStep::Abandoned { .. }) | Err(_) =>
            {
                // The locked validation above passed and destination slots
                // are pre-allocated; this branch is unreachable in correct
                // operation. Panic in debug builds only.
                debug_assert!(
                    false,
                    "transfer_caps: unexpected move failure after locked validation"
                );
                *out = 0;
            }
        }
    }

    // SAFETY: saved1 and saved2 came from the lock_cspace_pair call above.
    unsafe { crate::cap::unlock_cspace_pair(src_cspace, dst_cspace, saved1, saved2) };

    crate::cap::DERIVATION_LOCK.write_unlock();

    for obj in releases.iter().flatten()
    {
        // SAFETY: each is a freed source slot's reference; syscall context
        // with no lock held (`DERIVATION_LOCK` and both `CSpace` locks were
        // released above; the caller holds none, per this function's
        // contract).
        unsafe { release_moved_object(*obj) };
    }
    // Still no lock held, as `move_cap_drive` requires.
    for (out, mv) in dst_handles_out.iter_mut().zip(&pending)
    {
        if let Some(mv) = mv
        {
            *out = match move_cap_drive(*mv)
            {
                MoveStep::Done { handle, .. } | MoveStep::Abandoned { handle } => handle,
                MoveStep::Lost(_) | MoveStep::Pending(_) => 0,
            };
        }
    }

    Ok(cap_count)
}

// ── IPC syscall handlers ──────────────────────────────────────────────────────

/// [`transfer_caps`] between two threads both live for the whole call, whose
/// `CSpace` identities are copied here: the path for a sender and a receiver
/// neither of which a canceller can free meanwhile. A sender a receive bound
/// is not one of them; `sys_ipc_recv` passes the identity `BoundSender`
/// copied under `ep.lock` to [`transfer_caps`] instead.
///
/// # Safety
/// `src_tcb` and `dst_tcb` must be valid TCBs for the duration of the call:
/// the running thread, a thread a won reply claim pins, or one a
/// `wake_in_flight` pin keeps. [`transfer_caps`]'s contract holds.
#[cfg(not(test))]
unsafe fn transfer_caps_between_threads(
    src_tcb: *const crate::sched::thread::ThreadControlBlock,
    src_handles: &[u64],
    dst_tcb: *const crate::sched::thread::ThreadControlBlock,
    dst_handles_out: &mut [u64; MSG_CAP_SLOTS_MAX],
) -> Result<usize, SyscallError>
{
    // SAFETY: src_tcb is valid for the call (contract).
    let src = unsafe { crate::cap::CSpaceIdentity::of_thread(src_tcb) };
    // SAFETY: dst_tcb is valid for the call (contract).
    let dst = unsafe { crate::cap::CSpaceIdentity::of_thread(dst_tcb) };
    // SAFETY: transfer_caps's contract holds (contract).
    unsafe { transfer_caps(src, src_handles, dst, dst_handles_out) }
}

/// Move the caps carried by a `SYS_IPC_CALL` message from the running caller's
/// `CSpace` into a server that was already blocked in recv, replacing the
/// sender's handles that `endpoint_call` copied into the server's `ipc_msg`
/// with the destination handles, so it publishes them when it resumes.
///
/// Runs in the caller's context: the caller's `CSpace` is live (it is the
/// running thread) and `server_tcb` is pinned by the `wake_in_flight` claim
/// `endpoint_call` set with its claim, under `ep.lock` or, on the local claim
/// of a receiver parked in this CPU's slot, under no lock (not yet enqueued, so
/// it cannot run).
/// Doing the move here keeps the server's resumed `sys_ipc_recv` off the
/// hazardous path of re-deriving the caller from `reply_tcb`, which a concurrent
/// `cancel_ipc_block` / `dealloc_object(Thread)` can clear to null or free. The
/// server pre-allocated worst-case headroom before blocking, so the move cannot
/// OOM; on failure — reachable when a source cap goes stale or is pinned by an
/// in-flight revoke, move, IPC capability transfer, or range split between the send and this
/// transfer, or its object reaches the reference ceiling meanwhile — the
/// message is delivered without caps (the sender keeps them; the
/// transfer fails atomically) rather than stranding the already-parked caller.
///
/// # Safety
/// `caller_tcb` must be the running thread; `server_tcb` a valid TCB pinned by
/// `wake_in_flight` and not yet enqueued, whose `ipc_msg` holds the call's
/// message. No lock may be held (the `transfer_caps` contract).
#[cfg(not(test))]
unsafe fn deliver_call_caps(
    caller_tcb: *mut crate::sched::thread::ThreadControlBlock,
    server_tcb: *mut crate::sched::thread::ThreadControlBlock,
)
{
    // SAFETY: server_tcb is pinned and not yet enqueued (so it cannot be
    // running); the pin's holder, this call, owns its ipc_msg.
    let handles = unsafe { (*server_tcb).ipc_msg.caps() };
    if handles.is_empty()
    {
        return;
    }
    let mut dst_handles = [0u64; MSG_CAP_SLOTS_MAX];
    // SAFETY: caller_tcb is the running caller; server_tcb a valid TCB
    // pinned by wake_in_flight; this function's caller holds no lock.
    let transferred =
        unsafe { transfer_caps_between_threads(caller_tcb, handles, server_tcb, &mut dst_handles) }
            .unwrap_or(0);
    // SAFETY: as for the read above; finalizing its cap results is race-free.
    unsafe {
        (*server_tcb)
            .ipc_msg
            .set_caps(leading(&dst_handles, transferred));
    }
}

/// Open a `sys_ipc_call` park episode: reset the reply disposition and
/// (debug) advance the episode counter. Must run while the calling thread
/// still owns its wake fields — claimability begins only when
/// `endpoint_call` publishes `reply_tcb` or links the caller on the send
/// queue, so no deposit site can race these stores. See
/// core/kernel/docs/ipc-internals.md § Park Dispositions and Episodes.
///
/// # Safety
/// `tcb` must be the current thread's valid TCB, about to enter
/// `endpoint_call`.
#[cfg(not(test))]
unsafe fn open_call_episode(tcb: *mut crate::sched::thread::ThreadControlBlock)
{
    // SAFETY: tcb is the running caller; fields are unclaimable until
    // endpoint_call publishes them.
    unsafe { crate::sched::thread::open_park_episode(tcb) };
    #[cfg(debug_assertions)]
    // SAFETY: tcb is the running caller's valid TCB.
    unsafe { &(*tcb).park_episode }.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
}

/// Consume the reply disposition the park episode's wake-claim winner
/// stamped. `Ok(())` means a REPLY deposit is present and `ipc_msg` is
/// readable; `Err(WouldBlock)` means a timed call expired; `Err(NoReceiver)`
/// means the endpoint's last capability with the Receive right went while the
/// call was queued; `Err(Interrupted)`
/// covers a cancelled episode (stop, server dealloc, teardown) and —
/// fail-closed — a spurious resume with no deposit at all. The Acquire pairs with the stamp's Release, ordering the deposit
/// payload before the caller's `ipc_msg` reads. Reading `ipc_msg` without
/// this gate was the #352 variant-B shape: a cancel/dealloc wake (or a
/// spurious resume) surfaced stale `ipc_msg` bytes to userspace as a
/// successful reply, clobbering the `Interrupted` the canceller deposited.
///
/// # Safety
/// `tcb` must be the current thread's valid TCB, resuming from a
/// `sys_ipc_call` park episode.
#[cfg(not(test))]
unsafe fn consume_call_disposition(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
) -> Result<(), SyscallError>
{
    // SAFETY: tcb valid per caller contract.
    let disposition = unsafe {
        (*tcb)
            .park_disposition
            .load(core::sync::atomic::Ordering::Acquire)
    };
    // Spurious-resume tripwire (#361): every legitimate wake stamps the
    // episode at its claim site; a stale or missing stamp means this resume
    // was produced by nothing that owed it (#352-class leaked wake).
    #[cfg(debug_assertions)]
    {
        // SAFETY: tcb valid per caller contract.
        let park = unsafe { &(*tcb).park_episode }.load(core::sync::atomic::Ordering::Relaxed);
        // SAFETY: tcb valid per caller contract.
        let deposit =
            unsafe { &(*tcb).deposit_episode }.load(core::sync::atomic::Ordering::Relaxed);
        debug_assert!(
            deposit == park,
            "sys_ipc_call: spurious resume tid={} park_episode={park} \
             deposit_episode={deposit} disposition={disposition}",
            // SAFETY: tcb valid per caller contract.
            unsafe { (*tcb).thread_id },
        );
    }
    if disposition == crate::sched::thread::PARK_DISPOSITION_REPLY
    {
        return Ok(());
    }
    // A timed call's expiry claimed the episode (send or reply phase).
    if disposition == crate::sched::thread::PARK_DISPOSITION_TIMED_OUT
    {
        return Err(SyscallError::WouldBlock);
    }
    // The endpoint's drain released the queued call: no receiver is left.
    if disposition == crate::sched::thread::PARK_DISPOSITION_NO_RECEIVER
    {
        return Err(SyscallError::NoReceiver);
    }
    // INTERRUPTED, or NONE (no deposit at all — spurious resume; the debug
    // tripwire above has already named it). Fail closed: Interrupted is
    // strictly better than surfacing stale ipc_msg bytes as a success.
    debug_assert!(
        disposition == crate::sched::thread::PARK_DISPOSITION_INTERRUPTED,
        "sys_ipc_call: resume with disposition={disposition} (no deposit)",
    );
    Err(SyscallError::Interrupted)
}

/// The scheduler deadline of a call bounded by `timeout_ms`: `0`, no
/// bound, for a `timeout_ms` of `0`.
#[cfg(not(test))]
fn call_deadline(timeout_ms: u32) -> u64
{
    if timeout_ms == 0
    {
        0
    }
    else
    {
        crate::sched::sleep_deadline_after_ms(u64::from(timeout_ms))
    }
}

/// The steps a call owes after its park: its endpoint pin's release, and the
/// yield, to the server its wake reserved (`sched::schedule_passing`) or
/// through `schedule()`. The ordering of [`finish_call`], over a trait so a
/// host model drives it.
trait CallFinish
{
    /// A thread the call's wake reserved (`sched::PassedThread`).
    type Passed;
    /// The teardown a release owes when it dropped the object's last
    /// reference (`cap::object::LastRef`).
    type LastRef;

    /// Release the pin, returning the teardown when the pin was the last
    /// reference; opens no interrupt window.
    ///
    /// # Safety
    /// [`finish_call`]'s.
    unsafe fn release_pin(&mut self) -> Option<Self::LastRef>;
    /// Settle the reservation by link (`sched::link_passed_now`).
    ///
    /// # Safety
    /// [`finish_call`]'s.
    unsafe fn link_passed(&mut self, passed: Self::Passed);
    /// Free the object; may open interrupt windows.
    ///
    /// # Safety
    /// [`finish_call`]'s.
    unsafe fn teardown(&mut self, last: Self::LastRef);
    /// The direct switch to the reserved thread (`sched::schedule_passing`).
    ///
    /// # Safety
    /// [`finish_call`]'s.
    unsafe fn switch_to(&mut self, passed: Self::Passed);
    /// `schedule(Requeue::IfRunnable)`.
    ///
    /// # Safety
    /// [`finish_call`]'s.
    unsafe fn schedule(&mut self);
}

/// Release the call's pin and yield, keeping a reservation free of interrupt
/// windows: a reservation reaches its direct switch with no interrupt window
/// opened since it was made, so a release that dropped the endpoint's last
/// reference first settles the reservation by link, then frees the endpoint,
/// then yields by `schedule()`, the order of a wake that links
/// (core/kernel/docs/scheduling-internals.md § Wake Protocol Invariants, "The
/// direct switch").
///
/// # Safety
/// Syscall context with interrupts disabled and no lock held, the calling
/// thread's park committed; `passed` is a reservation of this syscall's wake,
/// with no `schedule()` since.
#[inline]
unsafe fn finish_call<F: CallFinish>(f: &mut F, passed: Option<F::Passed>)
{
    // SAFETY: this function's contract, which each step's is.
    let last = unsafe { f.release_pin() };
    if let Some(passed) = passed
    {
        let Some(last) = last
        else
        {
            // SAFETY: the reservation, with no window opened since it was made.
            unsafe { f.switch_to(passed) };
            return;
        };
        // SAFETY: this function's contract; the link settles the reservation
        // before the teardown below opens any window.
        unsafe { f.link_passed(passed) };
        // SAFETY: this function's contract; no reservation is held.
        unsafe { f.teardown(last) };
    }
    else if let Some(last) = last
    {
        // SAFETY: this function's contract; no reservation is held.
        unsafe { f.teardown(last) };
    }
    // SAFETY: this function's contract; no reservation is held.
    unsafe { f.schedule() };
}

/// The kernel's [`CallFinish`]: `sys_ipc_call`'s endpoint pin.
#[cfg(not(test))]
struct KernelCallFinish
{
    pin: Option<super::PinnedCap>,
}

#[cfg(not(test))]
impl CallFinish for KernelCallFinish
{
    type Passed = crate::sched::PassedThread;
    type LastRef = crate::cap::object::LastRef;

    #[inline]
    unsafe fn release_pin(&mut self) -> Option<Self::LastRef>
    {
        self.pin.take().and_then(super::PinnedCap::release)
    }

    #[inline]
    unsafe fn link_passed(&mut self, passed: Self::Passed)
    {
        // SAFETY: finish_call's contract is link_passed_now's.
        unsafe { crate::sched::link_passed_now(passed) };
    }

    #[inline]
    unsafe fn teardown(&mut self, last: Self::LastRef)
    {
        // SAFETY: syscall context with interrupts disabled and no lock held,
        // release_ref's preconditions (finish_call's contract).
        unsafe { last.teardown() };
    }

    #[inline]
    unsafe fn switch_to(&mut self, passed: Self::Passed)
    {
        // SAFETY: the reservation of this syscall's wake, the caller's park
        // committed, with no schedule() since (finish_call's contract).
        unsafe { crate::sched::schedule_passing(passed) };
    }

    #[inline]
    unsafe fn schedule(&mut self)
    {
        // SAFETY: scheduler initialized; called from syscall context.
        unsafe { crate::sched::schedule(crate::sched::Requeue::IfRunnable) };
    }
}

/// `SYS_IPC_CALL` (0): synchronous call on an endpoint.
///
/// arg0 = endpoint cap handle, arg1 = label, arg2 = `data_count` in bits
/// 0..31 and `timeout_ms` in bits 32..63 ([`syscall::ipc_call_count_arg`]),
/// arg3 = `cap_count` (0-4); the `cap_count` cap handles are read from the
/// caller's IPC buffer at word `MSG_CAP_HANDLES_WORD`.
///
/// A nonzero `timeout_ms` bounds the whole call, its wait for a receiver and
/// its wait for the reply: on expiry the call returns `WouldBlock`, and a
/// reply the server sends later fails with `InvalidCapability`. `0` waits
/// without bound.
///
/// If `cap_count` > 0, the endpoint cap must have `EpRights::GRANT`. Capabilities
/// at the specified slots are moved from the caller's `CSpace` to the server's
/// `CSpace` all-or-nothing with the message: doomed transfers (duplicate,
/// stale, or slots pinned by an in-flight revoke, move, IPC capability
/// transfer, or range split) are rejected before blocking; a refusal that arises only after the
/// caller has blocked degrades to delivery with zero caps (the caller keeps its
/// capabilities).
///
/// Fails with `NoReceiver`, at once or when queued, once no capability with
/// the Receive right on the endpoint is left
/// (`ipc::endpoint::EndpointState::receivers`).
///
/// The `data_count` data words are read from the caller's message registers
/// MR0..MR5 when `data_count` is at most `MSG_REGS_DATA_MAX`, and from its
/// IPC buffer otherwise ([`read_data_words`]).
///
/// Blocks caller until a server replies. On return, the label and the
/// delivered count word (`syscall::ipc_delivered_counts`) are in the return
/// registers, and the reply's data words in the message registers or the IPC
/// buffer by its count ([`deliver_data_words`]). Reply-direction cap handles
/// are written to the IPC buffer at word `MSG_DATA_WORDS_MAX` when a cap was
/// delivered.
#[cfg(not(test))]
pub fn sys_ipc_call(tf: UserFrame) -> Result<u64, SyscallError>
{
    let ep_idx = tf.arg(0);
    let label = tf.arg(1);
    // A count no usize holds is above either bound, so it clamps to the bound.
    let data_count = usize::try_from(syscall::ipc_call_data_count(tf.arg(2)))
        .map_or(MSG_DATA_WORDS_MAX, |n| n.min(MSG_DATA_WORDS_MAX));
    let timeout_ms = syscall::ipc_call_timeout_ms(tf.arg(2));
    let cap_count =
        usize::try_from(tf.arg(3)).map_or(MSG_CAP_SLOTS_MAX, |n| n.min(MSG_CAP_SLOTS_MAX));

    // SAFETY: current_tcb() valid from syscall context.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // SAFETY: tcb is valid.
    let cspace_ptr = unsafe { (*tcb).cspace };

    // Determine required rights: SEND always; GRANT additionally when sending caps.
    let required_rights = if cap_count > 0
    {
        EpRights::SEND | EpRights::GRANT
    }
    else
    {
        EpRights::SEND
    };

    // SAFETY: cspace_ptr validated above.
    let slot = unsafe { lookup_cap(cspace_ptr, ep_idx, required_rights) }?;
    let caller_badge = slot.badge;

    // Extract EndpointState pointer from the slot's object.
    // SAFETY: slot.object is a NonNull<KernelObjectHeader> at offset 0 of
    // EndpointObject; EndpointObject.state is valid.
    let ep_state = unsafe {
        let obj_ptr = slot.object.ok_or(SyscallError::InvalidCapability)?.as_ptr();
        let ep_obj = obj_ptr.cast::<crate::cap::object::EndpointObject>();
        (*ep_obj).state
    };

    // SAFETY: tcb is valid; ipc_buffer is written only by this thread's own
    // SYS_IPC_BUFFER_SET, and is user-mapped or 0.
    let buf = unsafe { (*tcb).ipc_buffer };
    // Stage the message in place, in this thread's own ipc_msg: endpoint_call
    // copies its valid part into a waiting server, or leaves it there for the
    // receive that binds this caller from the send queue.
    // SAFETY: tcb is the running thread outside any park, so it owns its
    // ipc_msg: no other thread reads or writes it before endpoint_call
    // publishes the call.
    let msg = unsafe { &mut (*tcb).ipc_msg };
    msg.begin(label, caller_badge);
    if data_count > 0
    {
        // SAFETY: tf is this caller's own frame; buf is its IPC buffer VA or 0.
        msg.fill_data(data_count, |words| unsafe {
            read_data_words(tf, buf, words)
        })?;
    }

    // The caller's full cap handles, copied once from its IPC buffer's cap
    // block. The cap move runs after rendezvous: in `deliver_call_caps` below
    // when a server was already waiting, or in `sys_ipc_recv`'s
    // immediate-delivery path when this caller queues on the send queue.
    if cap_count > 0
    {
        // SAFETY: buf validated by read_cap_handles.
        let handles = unsafe { read_cap_handles(buf, cap_count) }?;
        let handles = leading(&handles, cap_count);
        // Fail-fast reject before blocking (see prevalidate_sender_caps).
        // SAFETY: cspace_ptr validated above; no CSpace lock is held.
        unsafe { prevalidate_sender_caps(cspace_ptr, handles) }?;
        msg.set_caps(handles);
    }

    // Open the park episode while this thread still owns its wake fields
    // (claimability begins only inside endpoint_call).
    // SAFETY: tcb is the running caller.
    unsafe { open_call_episode(tcb) };

    let deadline = call_deadline(timeout_ms);

    // SAFETY: ep_state is the state of the Endpoint `slot` pins until the
    // drop below; tcb is the running thread (current_tcb above); no scheduler
    // lock and no ep.lock held.
    let result = unsafe {
        crate::ipc::endpoint::endpoint_call(
            ep_state,
            tcb,
            crate::sched::thread::IpcThreadState::BlockedOnReply,
            deadline,
        )
    };

    // The server the wake below reserved for this thread's dispatch, if any.
    let mut passed = None;
    if let crate::ipc::endpoint::CallRendezvous::Bound {
        server: woken_server,
        hint,
    } = result
    {
        // The server was already blocked in recv: endpoint_call completed the
        // rendezvous. Move any caps in this caller's context before waking the
        // server, so its resumed recv only publishes the results and never
        // re-derives this caller from reply_tcb (which a concurrent
        // cancel/dealloc of the caller can clear to null or free). See
        // `deliver_call_caps`.
        // SAFETY: tcb is the running caller; woken_server is a valid TCB pinned
        // by its wake_in_flight claim until its wake below, holding
        // the message endpoint_call copied; endpoint_call released ep.lock, so
        // no lock is held.
        unsafe {
            deliver_call_caps(tcb, woken_server);
        }
        // Enqueue the server and yield so it can run.
        debug_assert_eq!(
            // SAFETY: woken_server returned by endpoint_call; is valid TCB.
            unsafe { (*woken_server).magic },
            crate::sched::thread::TCB_MAGIC
        );
        // A committed park makes the hint Sync: this thread's schedule() below
        // follows before any return to user mode, so the server may run here,
        // and a pass here is reserved for that schedule() to switch to.
        // SAFETY: woken_server returned by endpoint_call; is valid TCB; a Sync
        // hint's caller is this running thread, its park committed.
        let target = unsafe { crate::sched::select_wake_target(woken_server, None, hint) };
        debug_assert!(target.cpu < crate::sched::MAX_CPUS);
        if hint == crate::sched::WakeHint::Sync && target.link == crate::sched::WakeLink::Front
        {
            // SAFETY: woken_server is a valid TCB, pinned by the bind's claim;
            // target, a pass, came from select_wake_target with Sync, this
            // thread's park committed; a reservation goes to finish_call
            // below, which settles it (schedule_passing, or link_passed_now
            // before a last release's teardown) with interrupts disabled from
            // the reservation until then.
            passed = unsafe { crate::sched::wake_passing(woken_server, target) };
        }
        else
        {
            // SAFETY: woken_server is a valid TCB; target came from
            // select_wake_target.
            unsafe { crate::sched::enqueue_and_wake_at(woken_server, target) };
        }
    }
    else if let crate::ipc::endpoint::CallRendezvous::NoReceiver = result
    {
        // No thread can receive on the endpoint again; nothing was queued or
        // parked, and `slot`'s pin drops on return.
        return Err(SyscallError::NoReceiver);
    }

    // Release the endpoint pin before the yield (the pin-before-park rule of
    // `PinnedCap`): the park's binding now keeps this thread reachable, and
    // the endpoint's drain claims it if no capability with the Receive right
    // is left. Then yield CPU — the current thread is now Blocked — to the
    // reserved server when the rules run it next.
    // SAFETY: syscall context with interrupts disabled and no lock held; a
    // reservation in passed is this syscall's wake above, this thread's park
    // committed, with no schedule() since.
    unsafe { finish_call(&mut KernelCallFinish { pin: Some(slot) }, passed) };

    // On resume: consume the disposition the episode's wake-claim winner
    // stamped; only a REPLY deposit makes ipc_msg readable.
    // SAFETY: tcb still valid after resume.
    unsafe { consume_call_disposition(tcb) }?;

    // Deliver the reply, which the replier (sys_ipc_reply after
    // endpoint_reply) wrote in this thread's ipc_msg: its data words and cap
    // results, in this thread's own address space.
    // SAFETY: tcb still valid; the replier wrote ipc_msg before the REPLY
    // disposition consumed above, and no other thread writes it until this
    // one parks again, so the shared reference lives through no write.
    let reply = unsafe { &(*tcb).ipc_msg };
    // SAFETY: tf is this thread's own frame and buf its IPC buffer, in its own
    // address space.
    let counts = unsafe { deliver_message(tf, buf, reply) };
    tf.set_ipc_call_return(0, reply.label, counts);
    Ok(0) // primary return; set_ipc_call_return already wrote all three values
}

/// Deliver `msg`, a message or reply in the running thread's own `ipc_msg`, to
/// that thread: its data words into its message registers or IPC buffer `buf`
/// ([`deliver_data_words`]) and its delivered capability handles into the
/// buffer's result block ([`write_cap_results`]). Returns the delivered count
/// word for the return registers (`syscall::ipc_delivered_counts`).
///
/// # Safety
/// `tf` must be the running thread's own frame, running in its own address
/// space, and `buf` its IPC buffer VA or 0.
#[cfg(not(test))]
unsafe fn deliver_message(tf: UserFrame, buf: u64, msg: &Message) -> u64
{
    let data = msg.data();
    if !data.is_empty()
    {
        // SAFETY: tf and buf are the receiving thread's (contract).
        unsafe { deliver_data_words(tf, buf, data) };
    }
    // The result block is written only when a cap was delivered.
    // SAFETY: buf is the receiving thread's IPC buffer VA or 0 (contract).
    unsafe { write_cap_results(buf, msg.caps()) };
    syscall::ipc_delivered_counts(data.len() as u64, msg.caps().len() as u64)
}

/// Occurrence counter for [`log_recv_preallocate_failure`].
#[cfg(not(test))]
static RECV_PREALLOC_FAIL_COUNT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

/// Rate-limited diagnostic (#365): a receiver whose `CSpace` cannot provide
/// `MSG_CAP_SLOTS_MAX` slot headroom fails `SYS_IPC_RECV` before parking, so
/// an unguarded recv loop retries at syscall rate — and the wedged process
/// may have no log channel of its own (memmgr). Log occurrences at powers of
/// two: flood-proof against an unguarded spinner, while later wedges still
/// surface and the occurrence count itself conveys the spin rate. The cause
/// mirrors the `CapError` distinction (#366): the directory's structural
/// ceiling versus refillable slot-page-pool depletion.
#[cfg(not(test))]
fn log_recv_preallocate_failure(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    err: &crate::cap::CapError,
)
{
    use core::sync::atomic::Ordering;
    let n = RECV_PREALLOC_FAIL_COUNT
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    if !n.is_power_of_two()
    {
        return;
    }
    let cause = match err
    {
        crate::cap::CapError::OutOfSlots => "structural-ceiling",
        crate::cap::CapError::PoolExhausted => "slot-page-pool-exhausted",
        crate::cap::CapError::InvalidIndex | crate::cap::CapError::WxViolation => "unexpected",
    };
    // SAFETY: tcb is the live caller's TCB, validated by the syscall entry.
    let tid = unsafe { (*tcb).thread_id };
    crate::kprintln!(
        warn: "ipc: recv cap-slot pre-allocation failed, tid={tid} cause={cause} occurrence={n}"
    );
}

/// What the receive step of `SYS_IPC_RECV` and `SYS_IPC_REPLY_RECV` did.
#[cfg(not(test))]
enum Received
{
    /// A caller was waiting and is bound to the receiver.
    Bound(crate::ipc::endpoint::BoundSender),
    /// No caller was waiting and the receiver's park committed: its
    /// `schedule()` blocks it.
    Parked,
    /// No caller was waiting and the receiver's park was refused: its
    /// `schedule()` does not block it.
    ParkRefused,
}

/// The syscall a [`receive_on`] belongs to.
#[cfg(not(test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReceiveOf
{
    /// `SYS_IPC_RECV`.
    Recv,
    /// `SYS_IPC_REPLY_RECV`, after its reply.
    ReplyRecv,
}

/// The receive step of `SYS_IPC_RECV` on `ep_state`: [`Received`] when a
/// caller was waiting or `tcb` parked on the recv queue (or its park was
/// refused), `Err(WouldBlock)` for an empty try-once, and `Err(NoReceiver)`
/// when no capability with the Receive right on the endpoint is left.
///
/// `of` names the syscall the receive belongs to; whether it is
/// `SYS_IPC_REPLY_RECV` is recorded in `tcb`'s `serves_reply_recv` before
/// the receive can link `tcb` on the recv queue.
///
/// # Safety
/// `ep_state` must be a pinned Endpoint's state and `tcb` the running thread,
/// with no scheduler lock and no `ep.lock` held.
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "SYS_IPC_RECV and SYS_IPC_REPLY_RECV share this receive; out of line, every \
              plain round trip pays a frame and the callee-saved spills of its body"
)]
#[inline(always)]
unsafe fn receive_on(
    ep_state: *mut crate::ipc::endpoint::EndpointState,
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    timeout_ms: u64,
    of: ReceiveOf,
) -> Result<Received, SyscallError>
{
    // Before the receive's park: a claimant of a park in a slot finds tcb
    // through the slot record, whose SeqCst publish orders this store before
    // the claim; one of a queued park dequeues tcb under ep.lock, whose release
    // after the link does.
    // SAFETY: tcb is the running thread (the caller's contract), and the mark
    // is an atomic.
    unsafe {
        (*tcb).serves_reply_recv.store(
            of == ReceiveOf::ReplyRecv,
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    let try_once = timeout_ms == syscall::WAIT_TRY_ONCE;
    let received = if try_once
    {
        // SAFETY: the caller's contract.
        unsafe { crate::ipc::endpoint::endpoint_try_recv(ep_state, tcb) }
    }
    else
    {
        let deadline = if timeout_ms == 0
        {
            0
        }
        else
        {
            crate::sched::sleep_deadline_after_ms(timeout_ms)
        };
        // SAFETY: the caller's contract.
        unsafe { crate::ipc::endpoint::endpoint_recv(ep_state, tcb, deadline) }
    };
    match received
    {
        Ok(bound) => Ok(Received::Bound(bound)),
        Err(crate::ipc::endpoint::RecvMiss::NoSender) if try_once => Err(SyscallError::WouldBlock),
        Err(crate::ipc::endpoint::RecvMiss::NoSender) => Ok(Received::Parked),
        Err(crate::ipc::endpoint::RecvMiss::ParkRefused) => Ok(Received::ParkRefused),
        Err(crate::ipc::endpoint::RecvMiss::NoReceiver) => Err(SyscallError::NoReceiver),
    }
}

/// `SYS_IPC_RECV` (2): receive the next message on an endpoint.
///
/// arg0 = endpoint cap index, arg1 = `timeout_ms`: `0` waits without bound,
/// [`syscall::WAIT_TRY_ONCE`] (`u64::MAX`) never parks, and any other value
/// bounds the wait; an empty try-once and an expiry return `WouldBlock`.
///
/// First releases a caller still bound by an earlier receive this thread never
/// replied to (its call returns `Interrupted`; a fault-blocked caller is
/// killed, or, blocked on its restartable syscall's user copy, has that
/// syscall fail with `InvalidAddress`; and one blocked in an upcall delivery
/// has the upcall dropped and resumes), once the capability check and the
/// cap-slot pre-allocation pass. A try-once receive releases it only when it
/// binds the next caller, and an empty one leaves it bound.
/// Fails with `NoReceiver`, at once or when parked, once no capability with
/// the Receive right on the endpoint is left (the caller's own was freed
/// after its lookup).
/// Blocks server until a caller sends. On return, the message label, badge,
/// and delivered count word (`syscall::ipc_delivered_counts`) are in the
/// return registers, and the data words in the server's message registers or
/// IPC buffer by their count ([`deliver_data_words`]). If the message carried
/// capabilities, their delivered handles in the server's `CSpace` are written
/// to the IPC buffer at word `MSG_DATA_WORDS_MAX`.
#[cfg(not(test))]
pub fn sys_ipc_recv(tf: UserFrame) -> Result<u64, SyscallError>
{
    let ep_idx = tf.arg(0);
    let timeout_ms = tf.arg(1);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let cspace_ptr = unsafe { (*tcb).cspace };
    // SAFETY: cspace_ptr validated above.
    let slot = unsafe { lookup_cap(cspace_ptr, ep_idx, EpRights::RECEIVE) }?;

    // SAFETY: slot validated; object pointer is valid Endpoint.
    let ep_state = unsafe {
        let obj_ptr = slot.object.ok_or(SyscallError::InvalidCapability)?.as_ptr();
        let ep_obj = obj_ptr.cast::<crate::cap::object::EndpointObject>();
        (*ep_obj).state
    };

    // SAFETY: cspace_ptr validated above: the running thread's own CSpace,
    // live while it runs; tcb is the running thread; no lock is held.
    unsafe { preallocate_receive(tcb, cspace_ptr) }?;

    // Open the park episode before the recv-queue link can publish.
    // SAFETY: tcb is the running caller, not yet claimable.
    unsafe { crate::sched::thread::open_park_episode(tcb) };

    // SAFETY: ep_state is the state of the Endpoint `slot` pins until the drop
    // before the park below (or the return of the immediate delivery); tcb is
    // the running thread (current_tcb above); no scheduler lock and no ep.lock
    // held.
    let result = unsafe { receive_on(ep_state, tcb, timeout_ms, ReceiveOf::Recv) }?;

    // SAFETY: tcb validated above; ipc_buffer is written only by this thread's
    // own SYS_IPC_BUFFER_SET, so it cannot change during this syscall.
    let server_buf = unsafe { (*tcb).ipc_buffer };

    if let Received::Bound(bound) = result
    {
        // A caller was waiting; deliver message immediately. The caller's TCB
        // is not read from here on: once the endpoint lock dropped, a
        // canceller (a stop, a timed call's expiry, a teardown) may have
        // claimed the binding and woken it, and it may have exited and been
        // freed. Its message was copied into this thread's ipc_msg, and its
        // CSpace identity into `bound`, under the lock.
        //
        // Transfer caps from caller to server (if any). The pre_allocate
        // above makes a destination OOM unlikely but does not reserve the
        // headroom. A failure here (a source cap gone stale or pinned by an
        // in-flight revoke, move, IPC capability transfer, or range split, a cap's object at
        // the reference ceiling, or a destination OOM) is post-commit —
        // endpoint_recv already dequeued the sender and rebound it
        // BlockedOnReply — so the message MUST still be delivered: degrade to
        // zero caps (the transfer fails atomically, so the sender keeps its
        // caps) rather than losing the consumed message and stranding the
        // sender, mirroring `deliver_call_caps`.
        // SAFETY: tcb is the running receiver, whose ipc_msg holds the bound
        // message; the receive released ep.lock, so no lock is held.
        unsafe { take_bound_caps(tcb, bound.cspace) };
        // SAFETY: tcb is the running receiver; tf is its own frame and
        // server_buf its IPC buffer, in its own address space.
        unsafe { deliver_received(tf, tcb, server_buf) };
        return Ok(0);
    }
    // else: No caller; server is now Blocked on recv queue. Yield.

    // Release the endpoint pin before parking (the pin-before-park rule of
    // `PinnedCap`); the endpoint's drain claims this receiver from its recv
    // queue once no capability with the Receive right is left.
    drop(slot);

    // SAFETY: tcb is the running receiver, whose receive parked it (or had its
    // park refused) in this syscall; tf is its own frame and server_buf its
    // IPC buffer; no lock is held; a receive makes no reservation.
    unsafe { deliver_after_park(tf, tcb, server_buf, None) }
}

/// Pre-allocate the receiving thread `tcb`'s `CSpace`, at `cspace_ptr`, for a
/// message's worst-case incoming capability count (`MSG_CAP_SLOTS_MAX`)
/// before either delivery path of a receive can transition any IPC state.
///
/// A cap-transfer failure on either path degrades to zero-cap delivery (the
/// sender keeps its caps), so pre-growing the destination here makes OOM
/// unlikely on both the immediate-delivery path and the resumed-recv path
/// (`deliver_call_caps`). General allocations never take the last
/// `IPC_RECV_RESERVE` (= `MSG_CAP_SLOTS_MAX`) free slots
/// (core/kernel/docs/capability-internals.md § IPC Receive Reserve), so this
/// succeeds without growth on a `CSpace` whose general slots are exhausted;
/// it fails only once received caps have taken the reserve and the pool
/// cannot grow. The `CSpace` lock is dropped before `endpoint_recv`, so a
/// sibling thread's transfer into this `CSpace` can take reserved slots
/// meanwhile; `transfer_caps`'s locked `pre_allocate` then grows again, and
/// a failure of that grow fails the transfer, which degrades to zero-cap
/// delivery.
///
/// # Errors
/// `QuotaExceeded` when the `CSpace` directory is structurally full, and
/// `OutOfMemory` when its slot-page pool is exhausted.
///
/// # Safety
/// `tcb` must be the running thread and `cspace_ptr` its own `CSpace`, live
/// while it runs; no lock may be held.
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "SYS_IPC_RECV and SYS_IPC_REPLY_RECV share this pre-allocation; out of line, \
              every plain round trip pays a frame and the callee-saved spills of its body"
)]
#[inline(always)]
unsafe fn preallocate_receive(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    cspace_ptr: *mut CSpace,
) -> Result<(), SyscallError>
{
    // SAFETY: cspace_ptr is the running thread's own CSpace (contract).
    let lock = unsafe { &(*cspace_ptr).lock };
    // SAFETY: lock_raw pairs with the unlock_raw below.
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: cspace_ptr is live (as above), and its held lock serialises its
    // slots.
    let r = unsafe { (*cspace_ptr).pre_allocate(MSG_CAP_SLOTS_MAX) };
    // SAFETY: cspace_ptr is live (as above).
    let lock = unsafe { &(*cspace_ptr).lock };
    // SAFETY: paired with the lock_raw above.
    unsafe { lock.unlock_raw(saved) };
    r.map_err(|e| {
        log_recv_preallocate_failure(tcb, &e);
        SyscallError::from(e)
    })
}

/// The end of a receive that bound no caller: block at `schedule()` (which
/// returns at once when the park was refused or already woken), then report
/// the park's cancellation or deliver the message a waking caller deposited.
///
/// # Errors
/// `Interrupted` (a stop or upcall cancelled the park), `WouldBlock` (a
/// timed receive expired), and `NoReceiver` (the endpoint's last capability
/// with the Receive right went).
///
/// # Safety
/// `tcb` must be the running thread, whose receive in this syscall opened a
/// park episode and parked it (or had the park refused); `tf` its own frame,
/// running in its own address space, and `server_buf` its IPC buffer VA or 0;
/// no lock may be held. `passed`, when given, is the reservation of a
/// [`wake_passing`](crate::sched::wake_passing) this thread made after its
/// park committed in this syscall, with no `schedule()` since and interrupts
/// disabled throughout.
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "SYS_IPC_RECV and SYS_IPC_REPLY_RECV share this resume; out of line, every \
              plain round trip pays a frame and the callee-saved spills of its body"
)]
#[inline(always)]
unsafe fn deliver_after_park(
    tf: UserFrame,
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    server_buf: u64,
    passed: Option<crate::sched::PassedThread>,
) -> Result<u64, SyscallError>
{
    if let Some(caller) = passed
    {
        // SAFETY: the reservation of this syscall's reply wake, made after
        // this thread's park committed, with no schedule() since (contract).
        unsafe { crate::sched::schedule_passing(caller) };
    }
    else
    {
        // SAFETY: scheduler initialized; called from syscall context.
        unsafe { crate::sched::schedule(crate::sched::Requeue::IfRunnable) };
    }

    // A cancellation claim (stop while parked, or a stop that won against the
    // park commit) stamped the episode INTERRUPTED, the endpoint's recv-queue
    // drain (no receiver left) NO_RECEIVER, and a timed receive's expiry
    // TIMED_OUT; consume it before
    // the ipc_msg read — publishing the stale message into the server's
    // userspace buffer as a success was the #363 recv surface.
    // SAFETY: tcb still valid after resume.
    match unsafe { crate::sched::thread::consume_park_cancel(tcb) }
    {
        crate::sched::thread::ParkCancel::None =>
        {}
        crate::sched::thread::ParkCancel::Interrupted => return Err(SyscallError::Interrupted),
        crate::sched::thread::ParkCancel::TimedOut => return Err(SyscallError::WouldBlock),
        crate::sched::thread::ParkCancel::NoReceiver => return Err(SyscallError::NoReceiver),
    }

    // On resume, deliver the message the waking caller copied into ipc_msg.
    //
    // The caller-side `sys_ipc_call` already performed any cap move in its own
    // context (where its CSpace is provably live) and replaced ipc_msg's
    // handles with the DESTINATION cap handles. We MUST NOT re-derive the
    // caller from reply_tcb to move caps here: a concurrent cancel/dealloc of
    // the caller may have cleared the slot to null or freed the caller, and
    // dereferencing it crashes under SMP load. We only publish the
    // already-moved results. See the server-was-waiting branch of
    // `sys_ipc_call`.
    // SAFETY: tcb is the running receiver, whose ipc_msg the waking caller
    // filled before its wake; tf is its own frame and server_buf its IPC
    // buffer, in its own address space.
    unsafe { deliver_received(tf, tcb, server_buf) };
    Ok(0)
}

/// Move the capabilities of the message a receive bound, which sits in the
/// running receiver `tcb`'s `ipc_msg` with its sender's handles, from the
/// sender's `CSpace`, named by `src`, into `tcb`'s, and replace the handles
/// with the delivered ones: none when the transfer is refused (the sender
/// keeps its caps).
///
/// # Safety
/// `tcb` must be the running thread, whose `ipc_msg` holds the message the
/// receive bound; no lock may be held (the `transfer_caps` contract).
#[cfg(not(test))]
unsafe fn take_bound_caps(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    src: crate::cap::CSpaceIdentity,
)
{
    // SAFETY: tcb is the running thread, which owns its ipc_msg (contract).
    let handles = unsafe { (*tcb).ipc_msg.caps() };
    if handles.is_empty()
    {
        return;
    }
    // SAFETY: tcb is the running receiver.
    let dst = unsafe { crate::cap::CSpaceIdentity::of_thread(tcb) };
    let mut dst_handles = [0u64; MSG_CAP_SLOTS_MAX];
    // SAFETY: no lock is held (contract).
    let transferred = unsafe { transfer_caps(src, handles, dst, &mut dst_handles) }.unwrap_or(0);
    // SAFETY: as for the read above.
    unsafe { (*tcb).ipc_msg.set_caps(leading(&dst_handles, transferred)) };
}

/// Deliver the message in the running receiver `tcb`'s `ipc_msg`, its
/// handles already the delivered ones, as `SYS_IPC_RECV` returns it: label,
/// badge and delivered count word in the return registers, data words and cap
/// results by [`deliver_message`].
///
/// # Safety
/// `tcb` must be the running thread, whose `ipc_msg` holds the received
/// message; `tf` its own frame, running in its own address space, and `buf`
/// its IPC buffer VA or 0.
#[cfg(not(test))]
unsafe fn deliver_received(
    tf: UserFrame,
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    buf: u64,
)
{
    // SAFETY: tcb is the running thread, which owns its ipc_msg (contract).
    let msg = unsafe { &(*tcb).ipc_msg };
    // SAFETY: tf and buf are the receiver's own (contract).
    let counts = unsafe { deliver_message(tf, buf, msg) };
    tf.set_ipc_recv_return(0, msg.label, msg.badge, counts);
}

/// `SYS_IPC_REPLY_RECV` (77): reply to the pending caller as `SYS_IPC_REPLY`
/// does, then receive on an endpoint as `SYS_IPC_RECV` does, with the reply's
/// caller wake deferred until the receive has decided.
///
/// arg0 = endpoint cap index, arg1 = reply label, arg2 = the reply's
/// `data_count` and `cap_count` ([`syscall::ipc_reply_recv_count_arg`]),
/// arg3 = the receive's `timeout_ms` (`SYS_IPC_RECV`'s policy). The reply's
/// data words are read from the message registers or the IPC buffer by their
/// count, and its cap handles from the IPC buffer, as for `SYS_IPC_REPLY`;
/// the received message returns as `SYS_IPC_RECV` returns it.
///
/// The endpoint lookup and the receive's cap-slot pre-allocation come first,
/// and their errors reply nothing and leave the binding. Then the reply runs
/// ([`deposit_reply`]); its errors return without receiving, and leave no
/// binding (a claimed caller is woken with the failure sentinel). Then the
/// receive runs, and only then is the caller woken: with [`WakeHint::Sync`]
/// when the receive parked, since the server then blocks, and with
/// [`WakeHint::WakerRuns`] otherwise, since the server runs on. A caller
/// placed on the server's CPU at the server's rank or above runs before the
/// server returns to user mode. A fault-blocked caller is woken the same way,
/// resuming in its fault path (core/kernel/docs/syscalls.md
/// § `SYS_IPC_REPLY_RECV`).
///
/// [`WakeHint::Sync`]: crate::sched::WakeHint::Sync
/// [`WakeHint::WakerRuns`]: crate::sched::WakeHint::WakerRuns
#[cfg(not(test))]
pub fn sys_ipc_reply_recv(tf: UserFrame) -> Result<u64, SyscallError>
{
    let ep_idx = tf.arg(0);
    let label = tf.arg(1);
    let counts = tf.arg(2);
    let timeout_ms = tf.arg(3);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Seraph targets 64-bit only; usize == u64 on all supported targets"
    )]
    let data_count = (syscall::ipc_reply_recv_data_count(counts) as usize).min(MSG_DATA_WORDS_MAX);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Seraph targets 64-bit only; usize == u64 on all supported targets"
    )]
    let cap_count = (syscall::ipc_reply_recv_cap_count(counts) as usize).min(MSG_CAP_SLOTS_MAX);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let cspace_ptr = unsafe { (*tcb).cspace };
    // SAFETY: cspace_ptr validated above.
    let slot = unsafe { lookup_cap(cspace_ptr, ep_idx, EpRights::RECEIVE) }?;
    // SAFETY: slot validated; object pointer is valid Endpoint.
    let ep_state = unsafe {
        let obj_ptr = slot.object.ok_or(SyscallError::InvalidCapability)?.as_ptr();
        let ep_obj = obj_ptr.cast::<crate::cap::object::EndpointObject>();
        (*ep_obj).state
    };
    // SAFETY: cspace_ptr is the running thread's own CSpace, live while it
    // runs; tcb is the running thread; no lock is held.
    unsafe { preallocate_receive(tcb, cspace_ptr) }?;

    // The reply gives the caller back its turn, before the receive below can
    // take the next caller's.
    // SAFETY: tcb is the calling thread's valid TCB and tf its frame; no lock
    // is held. The caller is woken below, on every path.
    let Replied { caller, returned } =
        unsafe { deposit_reply(tf, tcb, label, data_count, cap_count) }?;

    // Open the park episode before the recv-queue link can publish.
    // SAFETY: tcb is the running caller, not yet claimable.
    unsafe { crate::sched::thread::open_park_episode(tcb) };
    // SAFETY: ep_state is the state of the Endpoint `slot` pins until the drop
    // below; tcb is the running thread; no scheduler lock and no ep.lock held.
    let received = unsafe { receive_on(ep_state, tcb, timeout_ms, ReceiveOf::ReplyRecv) };
    drop(slot);

    // The deferred wake. The claim pinned the caller until now, so its level
    // is read before the wake, after which it may run and exit elsewhere. A
    // parked receive's wake may reserve the caller for the schedule() of
    // deliver_after_park below.
    let hint = if returned == crate::sched::turn::Returned::RanOut
    {
        crate::sched::WakeHint::None
    }
    else if matches!(received, Ok(Received::Parked))
    {
        crate::sched::WakeHint::Sync
    }
    else
    {
        crate::sched::WakeHint::WakerRuns
    };
    let (runs_first, passed) = if hint == crate::sched::WakeHint::Sync
    {
        // SAFETY: caller is pinned by the claim; its deposit is stamped, and
        // this is its wake. tcb is the running thread, the waker, its park
        // committed in this syscall, and its pin dropped before this wake;
        // its schedule() follows in deliver_after_park, which takes the
        // reservation, with interrupts disabled from the reservation until
        // then.
        (false, unsafe { wake_replied_passing(caller) })
    }
    else
    {
        // SAFETY: caller is pinned by the claim; its deposit is stamped, and
        // this is its wake. tcb is the running thread, the waker, which runs
        // on.
        (unsafe { wake_replied(caller, tcb, hint) }, None)
    };

    // SAFETY: tcb validated above; ipc_buffer is written only by this thread's
    // own SYS_IPC_BUFFER_SET, so it cannot change during this syscall.
    let server_buf = unsafe { (*tcb).ipc_buffer };
    let result = match received
    {
        Ok(Received::Bound(bound)) =>
        {
            debug_assert!(passed.is_none(), "a reservation without a parked receive");
            // SAFETY: as in sys_ipc_recv's immediate delivery: tcb is the
            // running receiver, whose ipc_msg holds the bound message; no
            // lock is held.
            unsafe { take_bound_caps(tcb, bound.cspace) };
            // SAFETY: tcb is the running receiver; tf is its own frame and
            // server_buf its IPC buffer, in its own address space.
            unsafe { deliver_received(tf, tcb, server_buf) };
            Ok(0)
        }
        Ok(Received::Parked | Received::ParkRefused) =>
        {
            // SAFETY: tcb is the running receiver, whose receive parked it (or
            // had its park refused) in this syscall; tf is its own frame and
            // server_buf its IPC buffer; no lock is held; passed is the
            // reservation of the reply wake above, made only for a parked
            // receive (its Sync hint).
            return unsafe { deliver_after_park(tf, tcb, server_buf, passed) };
        }
        Err(e) =>
        {
            debug_assert!(passed.is_none(), "a reservation without a parked receive");
            Err(e)
        }
    };
    if runs_first
    {
        // The server runs on and the caller waits on this CPU at its rank or
        // above: yield to it, at the tail of the server's level.
        // SAFETY: scheduler initialized; called from syscall context with no
        // lock held.
        unsafe { crate::sched::schedule(crate::sched::Requeue::Always) };
    }
    result
}

/// Wake `caller`, whose reply deposit the running server `server` has
/// stamped, placed by `hint`, leaving this CPU out when the server outranks
/// an RT caller and runs on ([`reply_wake_exclusion`]); a fair caller is
/// passed onto it whatever the server's class. Returns whether the
/// server must yield to it before returning to user mode: the wake is
/// [`WakeHint::WakerRuns`], it placed the caller at the tail of this CPU's
/// queue, and the server does not outrank the caller
/// (core/kernel/docs/ipc-internals.md § Reply-and-Receive Path). A caller
/// above the server's rank would preempt it at that return anyway; one at the
/// same rank would otherwise wait behind it until it blocks or its slice ends.
/// A caller the wake passed waits for that in the front segment, where the
/// server's run-on is bounded by the turns of the callers it serves.
///
/// [`reply_wake_exclusion`]: crate::sched::reply_wake_exclusion
///
/// # Safety
/// `caller` must be pinned by `server`'s won reply claim, its deposit
/// stamped, and this its only wake; `server` the running thread. The hint's
/// contract ([`select_wake_target`](crate::sched::select_wake_target)) holds.
///
/// [`WakeHint::WakerRuns`]: crate::sched::WakeHint::WakerRuns
#[cfg(not(test))]
#[inline]
unsafe fn wake_replied(
    caller: *mut crate::sched::thread::ThreadControlBlock,
    server: *mut crate::sched::thread::ThreadControlBlock,
    hint: crate::sched::WakeHint,
) -> bool
{
    // SAFETY: caller is pinned by the claim (contract); priority is read as a
    // hint, as the placement reads it.
    let caller_level = unsafe { (*caller).priority };
    // SAFETY: server is the running thread (contract).
    let server_level = unsafe { (*server).priority };
    let this_cpu = crate::arch::current::cpu::current_cpu() as usize;
    let exclude = crate::sched::reply_wake_exclusion(hint, server_level, caller_level, this_cpu);
    // SAFETY: the contract, which is select_reply_target's.
    let target = unsafe { crate::sched::select_reply_target(caller, exclude, hint) };
    // SAFETY: caller is pinned by the claim; target came from
    // select_wake_target.
    unsafe { crate::sched::enqueue_and_wake_at(caller, target) };
    hint == crate::sched::WakeHint::WakerRuns
        && target.cpu == this_cpu
        && target.link == crate::sched::WakeLink::Tail
        && !crate::sched::run_queue::outranks(server_level, caller_level)
}

/// [`wake_replied`] for a server whose receive parked in its
/// `SYS_IPC_REPLY_RECV` ([`WakeHint::Sync`]): no CPU is left out, as
/// [`reply_wake_exclusion`] leaves none for that hint, and a pass on this CPU
/// is reserved for the server's `schedule()`
/// ([`wake_passing`](crate::sched::wake_passing)). No server yields after
/// its park, so there is no `runs_first` answer.
///
/// [`reply_wake_exclusion`]: crate::sched::reply_wake_exclusion
///
/// # Safety
/// `caller` must be pinned by the running server's won reply claim, its
/// deposit stamped, and this its only wake; the server's receive parked it in
/// this syscall, and a returned reservation goes to [`deliver_after_park`]'s
/// `schedule_passing` with interrupts disabled until then.
///
/// [`WakeHint::Sync`]: crate::sched::WakeHint::Sync
#[cfg(not(test))]
#[inline]
unsafe fn wake_replied_passing(
    caller: *mut crate::sched::thread::ThreadControlBlock,
) -> Option<crate::sched::PassedThread>
{
    // SAFETY: the contract, which is select_reply_target's for a Sync hint.
    let target =
        unsafe { crate::sched::select_reply_target(caller, None, crate::sched::WakeHint::Sync) };
    if target.link == crate::sched::WakeLink::Front
    {
        // SAFETY: caller is pinned by the claim; target, a pass, came from
        // select_wake_target with Sync, the waker's park committed (contract).
        unsafe { crate::sched::wake_passing(caller, target) }
    }
    else
    {
        // SAFETY: caller is pinned by the claim; target came from
        // select_wake_target.
        unsafe { crate::sched::enqueue_and_wake_at(caller, target) };
        None
    }
}

/// A reply [`deposit_reply`] deposited: the claimed caller, whose wake the
/// syscall owes, and how the reply found the caller's turn when it moved it
/// back.
#[cfg(not(test))]
struct Replied
{
    /// The caller, a `SYS_IPC_CALL` caller or a fault-blocked thread, pinned
    /// by the won claim until its wake.
    caller: *mut crate::sched::thread::ThreadControlBlock,
    /// What [`return_turn`](crate::sched::turn::return_turn) found: the
    /// wake sends a caller whose turn ran out to the tail.
    returned: crate::sched::turn::Returned,
}

/// The reply of `SYS_IPC_REPLY` and `SYS_IPC_REPLY_RECV` as the running
/// server `tcb`: claim the binding, deposit the reply in the claimed caller
/// ([`reply_to_call`] for a `SYS_IPC_CALL` caller, [`reply_to_fault`] for a
/// fault-blocked thread), each deposit stamped whatever its outcome
/// ([`sys_ipc_reply`] describes the protocol), and move the caller's turn
/// back, all past the claim in [`finish_reply`]. Returns the caller and what
/// the turn's move found, the caller's wake left to the syscall, which places
/// it by what the server does next.
///
/// # Errors
/// `InvalidCapability` when no caller is bound, after the payload and
/// capability checks, whose errors take precedence; and every staging,
/// capability or destination error after the claim, which wakes the claimed
/// caller with the `IPC_REPLY_TRANSFER_FAILED` sentinel (or a fault-blocked
/// thread with the unhandled outcome) first, so no binding is left and no
/// wake is owed.
///
/// # Safety
/// `tcb` must be the calling thread's valid TCB and `tf` its frame, in
/// syscall context with no lock held. The returned caller must be woken
/// with `enqueue_and_wake` before the syscall returns: its `wake_in_flight`
/// pin holds its teardown until then.
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "SYS_IPC_REPLY and SYS_IPC_REPLY_RECV share this reply; out of line, every \
              plain round trip pays a frame and the callee-saved spills of its body"
)]
#[inline(always)]
unsafe fn deposit_reply(
    tf: UserFrame,
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    label: u64,
    data_count: usize,
    cap_count: usize,
) -> Result<Replied, SyscallError>
{
    // Claim the binding first. `endpoint_reply` CASes `reply_tcb` from the
    // bound caller to null; a canceller or a dealloc of either thread that
    // loses to it leaves the caller to this reply, and the caller's
    // `dealloc_object(Thread)` waits on its `wake_in_flight` pin, which only
    // this reply's wake clears. Every read of the caller below therefore
    // follows the claim.
    // SAFETY: tcb is the calling thread's valid TCB; no scheduler or endpoint
    // lock is held.
    let Some(caller) = (unsafe { crate::ipc::endpoint::endpoint_reply(tcb) })
    else
    {
        // No caller is bound (none pending, or a canceller already claimed
        // it, handing its turn back before its claim). A payload or cap check
        // that fails still reports its own error (the documented precedence);
        // otherwise the missing reply capability. The checks stage into the
        // replier's own ipc_msg, which the running thread owns and whose last
        // message it has already delivered.
        // SAFETY: tcb is the calling thread's valid TCB and tf its frame;
        // the running thread owns its ipc_msg.
        unsafe { stage_reply_payload(tf, tcb, label, data_count, cap_count, tcb) }?;
        return Err(SyscallError::InvalidCapability);
    };

    let mut reply = KernelReply {
        tf,
        server: tcb,
        caller,
        label,
        data_count,
        cap_count,
    };
    // SAFETY: tcb is the calling thread's valid TCB and tf its frame, in
    // syscall context with no lock held; caller is the thread whose reply
    // claim it won, pinned by that claim.
    let returned = unsafe { finish_reply(&mut reply) }?;
    Ok(Replied { caller, returned })
}

/// The steps of a reply past its won claim: the deposit for the claimed
/// caller's kind, the move of the caller's turn back, and the wake of a
/// caller whose reply failed. The ordering of [`finish_reply`], over a trait
/// so a host model drives it.
trait ReplyFinish
{
    /// The error a failed deposit returns to the server.
    type Error;

    /// Whether the claimed caller is a fault-blocked thread, not a
    /// `SYS_IPC_CALL` caller.
    ///
    /// # Safety
    /// [`finish_reply`]'s.
    unsafe fn is_fault(&self) -> bool;
    /// The deposit for a fault-blocked thread ([`reply_to_fault`]), stamped
    /// whatever its outcome.
    ///
    /// # Safety
    /// [`finish_reply`]'s.
    unsafe fn deposit_fault(&mut self) -> Result<(), Self::Error>;
    /// The deposit for a `SYS_IPC_CALL` caller ([`reply_to_call`]), stamped
    /// whatever its outcome.
    ///
    /// # Safety
    /// [`finish_reply`]'s.
    unsafe fn deposit_call(&mut self) -> Result<(), Self::Error>;
    /// Move the caller's turn back out of the server's word
    /// (`sched::turn::return_turn`).
    ///
    /// # Safety
    /// [`finish_reply`]'s.
    unsafe fn return_turn(&mut self) -> crate::sched::turn::Returned;
    /// Wake the caller of a failed reply, its failure deposit stamped, with
    /// no hint (`WakeHint::None`).
    ///
    /// # Safety
    /// [`finish_reply`]'s.
    unsafe fn wake_failed(&mut self);
}

/// Deposit the reply in the claimed caller for its kind, then move the
/// caller's turn back, then, when the deposit failed, wake the caller and
/// return the error. Every reply that claimed a caller, delivered or failed,
/// comes through here, so its turn moves back exactly once, before any wake
/// of the caller and before the syscall's receive can take the next caller's
/// turn: a thread never gains a turn by lending
/// (core/kernel/docs/scheduler.md § Time Slice Policy). A failed reply's
/// syscall returns the error and wakes no one, so the caller is woken here:
/// with no hint, since the server yields nowhere inside its reply's deposit,
/// where `SYS_IPC_REPLY_RECV` still holds its endpoint's pin, and the failed
/// reply's placement matters to no receive. Returns what the turn's move
/// found, the delivered reply's wake left to the syscall.
///
/// # Safety
/// Syscall context with no lock held, the running server having won the
/// reply claim of the caller `r` deposits in, which pins it until its wake.
#[expect(
    clippy::inline_always,
    reason = "the body of deposit_reply past its claim, on every plain round trip; out of line, \
              it pays a frame and the callee-saved spills of its body"
)]
#[inline(always)]
unsafe fn finish_reply<R: ReplyFinish>(r: &mut R)
-> Result<crate::sched::turn::Returned, R::Error>
{
    // SAFETY: this function's contract, which each step's is.
    let deposited = if unsafe { r.is_fault() }
    {
        // SAFETY: as above.
        unsafe { r.deposit_fault() }
    }
    else
    {
        // SAFETY: as above.
        unsafe { r.deposit_call() }
    };
    // SAFETY: as above; the caller is not yet woken.
    let returned = unsafe { r.return_turn() };
    if let Err(e) = deposited
    {
        // SAFETY: as above; the deposit is stamped and the turn moved back.
        unsafe { r.wake_failed() };
        return Err(e);
    }
    Ok(returned)
}

/// The kernel's [`ReplyFinish`]: the reply of `server`, the running thread,
/// with its `label` and counts, to the `caller` whose claim it won.
#[cfg(not(test))]
struct KernelReply
{
    tf: UserFrame,
    server: *mut crate::sched::thread::ThreadControlBlock,
    caller: *mut crate::sched::thread::ThreadControlBlock,
    label: u64,
    data_count: usize,
    cap_count: usize,
}

#[cfg(not(test))]
impl ReplyFinish for KernelReply
{
    type Error = SyscallError;

    #[inline]
    unsafe fn is_fault(&self) -> bool
    {
        // SAFETY: caller is pinned by the won claim (finish_reply's contract);
        // its ipc_state is stable until enqueue_and_wake clears it.
        let state = unsafe { (*self.caller).ipc_state };
        state == crate::sched::thread::IpcThreadState::BlockedOnFault
    }

    #[inline]
    unsafe fn deposit_fault(&mut self) -> Result<(), SyscallError>
    {
        // SAFETY: server is the calling thread's valid TCB and tf its frame;
        // caller is the fault-blocked thread whose reply claim it won; no lock
        // is held (finish_reply's contract).
        unsafe {
            reply_to_fault(
                self.tf,
                self.server,
                self.caller,
                self.label,
                self.data_count,
                self.cap_count,
            )
        }
    }

    #[expect(
        clippy::inline_always,
        reason = "the call arm of finish_reply, which every plain round trip runs; out of line, \
                  it pays a frame and the callee-saved spills of its body"
    )]
    #[inline(always)]
    unsafe fn deposit_call(&mut self) -> Result<(), SyscallError>
    {
        // SAFETY: as for deposit_fault, caller being a SYS_IPC_CALL caller.
        unsafe {
            reply_to_call(
                self.tf,
                self.server,
                self.caller,
                self.label,
                self.data_count,
                self.cap_count,
            )
        }
    }

    #[inline]
    unsafe fn return_turn(&mut self) -> crate::sched::turn::Returned
    {
        // SAFETY: caller is pinned by the claim; server is the running thread.
        unsafe { crate::sched::turn::return_turn(self.server, self.caller) }
    }

    #[inline]
    unsafe fn wake_failed(&mut self)
    {
        // SAFETY: caller pinned by the claim, its deposit stamped, and this
        // its only wake; server is the running thread. A WakeHint::None wake
        // never asks the server to yield.
        let must_yield =
            unsafe { wake_replied(self.caller, self.server, crate::sched::WakeHint::None) };
        debug_assert!(
            !must_yield,
            "a WakeHint::None reply wake asked the server to yield"
        );
    }
}

/// The deposit of [`deposit_reply`] for a `SYS_IPC_CALL` caller whose reply
/// claim the running server `server` won: stage the reply's `label`, its
/// `data_count` data words and its `cap_count` capabilities into the
/// caller and move the capabilities ([`stage_call_reply`]), or, on any
/// failure, replace what was staged with the synthetic
/// `IPC_REPLY_TRANSFER_FAILED` reply (the sentinel label, zero data, zero
/// caps); then stamp the deposit REPLY either way. The caller's wake is
/// [`deposit_reply`]'s on a failure and the syscall's otherwise.
///
/// # Errors
/// [`stage_call_reply`]'s, with the sentinel deposited and stamped.
///
/// # Safety
/// `server` must be the calling thread's valid TCB and `tf` its frame, in
/// syscall context with no lock held; `caller` is the parked
/// `SYS_IPC_CALL` caller whose reply claim it won inside `endpoint_reply`,
/// pinned by that claim, which makes this the episode's only deposit.
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "the call arm of deposit_reply, which every plain round trip runs; out of line, \
              it pays a frame and the callee-saved spills of its body"
)]
#[inline(always)]
unsafe fn reply_to_call(
    tf: UserFrame,
    server: *mut crate::sched::thread::ThreadControlBlock,
    caller: *mut crate::sched::thread::ThreadControlBlock,
    label: u64,
    data_count: usize,
    cap_count: usize,
) -> Result<(), SyscallError>
{
    // SAFETY: the contract, which is stage_call_reply's.
    let staged = unsafe { stage_call_reply(tf, server, caller, label, data_count, cap_count) };
    if staged.is_err()
    {
        // The sentinel replaces whatever the reply staged in the caller's
        // ipc_msg.
        // SAFETY: caller is pinned by the claim, which owns its ipc_msg until
        // the wake (contract).
        unsafe {
            (*caller)
                .ipc_msg
                .begin(syscall::IPC_REPLY_TRANSFER_FAILED, 0);
        }
    }
    // Deposit complete (label and data words for the caller's return and
    // message registers or its own IPC buffer write on resume, sys_ipc_call;
    // cap results for its cap-handle write; or the sentinel alone): stamp
    // REPLY. The claim, the reply_tcb CAS won inside endpoint_reply, makes
    // this the episode's only depositor; the stamp's Release orders the
    // ipc_msg writes before the resume's reads.
    // SAFETY: caller is pinned by the claim, whose winner is the episode's
    // only depositor.
    unsafe {
        crate::sched::thread::stamp_park_deposit(
            caller,
            crate::sched::thread::PARK_DISPOSITION_REPLY,
        );
    }
    staged
}

/// Stage the reply of [`reply_to_call`] in the claimed `caller`: read the
/// reply's data words and its cap handles straight into the caller's
/// `ipc_msg`, which the won claim owns until the wake, pre-validating the
/// cap slots, pre-allocate the caller's destination slots, move the caps
/// from `server`'s `CSpace` to the caller's, and replace the handles in the
/// caller's `ipc_msg` with the cap results, so that `sys_ipc_call` can write
/// them to the caller's IPC buffer when the caller resumes in its own
/// address space.
///
/// # Errors
/// [`stage_reply_payload`]'s; the destination pre-allocation's
/// (`InvalidCapability` for a caller `CSpace` the registry no longer
/// resolves, or its `CSpace`'s error); and the transfer's, reachable when a
/// source cap goes stale or gains an in-flight pin between the
/// pre-validation and the transfer. Each is post-claim: the caller still
/// takes a deposit ([`reply_to_call`]).
///
/// # Safety
/// As for [`reply_to_call`].
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "the staging of reply_to_call, on every plain round trip; out of line, it pays a \
              frame and the callee-saved spills of its body"
)]
#[inline(always)]
unsafe fn stage_call_reply(
    tf: UserFrame,
    server: *mut crate::sched::thread::ThreadControlBlock,
    caller: *mut crate::sched::thread::ThreadControlBlock,
    label: u64,
    data_count: usize,
    cap_count: usize,
) -> Result<(), SyscallError>
{
    // SAFETY: server is the calling thread's valid TCB and tf its frame;
    // caller is pinned by the won claim, which owns its ipc_msg until the
    // wake (contract).
    unsafe { stage_reply_payload(tf, server, label, data_count, cap_count, caller) }?;
    if cap_count == 0
    {
        return Ok(());
    }
    // Pre-allocating here keeps OOM out of the transfer below;
    // `transfer_caps` pre-allocates again under the locks it moves under, so
    // a slot consumed meanwhile is still caught.
    // SAFETY: caller is pinned by the won claim, so its TCB is live; no lock
    // is held (contract).
    unsafe { preallocate_reply_slots(caller, cap_count) }?;

    // Transfer caps from server to caller. Cap result handles replace the
    // server's handles in the caller's ipc_msg.
    // SAFETY: caller is pinned by the claim, which owns its ipc_msg.
    let handles = unsafe { (*caller).ipc_msg.caps() };
    let mut dst_handles = [0u64; MSG_CAP_SLOTS_MAX];
    // SAFETY: server is the running server; caller is pinned by the claim
    // and parked BlockedOnReply; no lock is held.
    let transferred =
        unsafe { transfer_caps_between_threads(server, handles, caller, &mut dst_handles) }?;
    // SAFETY: as for the read above.
    unsafe {
        (*caller)
            .ipc_msg
            .set_caps(leading(&dst_handles, transferred));
    }
    Ok(())
}

/// Pre-allocate `cap_count` destination slots for [`stage_call_reply`] in
/// the `CSpace` of `caller`, resolved through the registry under the
/// derivation lock (core/kernel/docs/capability-internals.md § Move).
///
/// Out of line: only a reply that carries capabilities runs it, and a copy
/// inlined into each of the two reply syscalls tips the compiler into calling
/// the registry lookup out of line on every path that resolves a `CSpace`.
///
/// # Errors
/// `InvalidCapability` for a caller `CSpace` the registry no longer
/// resolves, or the `CSpace`'s pre-allocation error.
///
/// # Safety
/// `caller` must be a live TCB, pinned by the running server's won reply
/// claim, in syscall context with no lock held.
#[cfg(not(test))]
#[inline(never)]
unsafe fn preallocate_reply_slots(
    caller: *mut crate::sched::thread::ThreadControlBlock,
    cap_count: usize,
) -> Result<(), SyscallError>
{
    crate::cap::DERIVATION_LOCK.write_lock();
    // SAFETY: caller is pinned by the won claim, so its TCB is live.
    let caller_cspace = unsafe { crate::cap::CSpaceIdentity::of_thread(caller) };
    let allocated = match caller_cspace.lookup()
    {
        Some(cs) =>
        {
            // SAFETY: cs is registry-resolved under the derivation lock, so
            // live.
            let lock = unsafe { &(*cs).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: cs is live (as above), and its held lock serialises its
            // slots.
            let r = unsafe { (*cs).pre_allocate(cap_count) };
            // SAFETY: cs is live (as above).
            let lock = unsafe { &(*cs).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            r.map_err(SyscallError::from)
        }
        None => Err(SyscallError::InvalidCapability),
    };
    crate::cap::DERIVATION_LOCK.write_unlock();
    allocated
}

/// `SYS_IPC_REPLY` (1): reply to a blocked caller.
///
/// arg0 = label, arg1 = `data_count`,
/// arg2 = `cap_count` (0-4); the data words are read from the server's
/// message registers MR0..MR5 when `data_count` is at most
/// `MSG_REGS_DATA_MAX` and from its IPC buffer otherwise
/// ([`read_data_words`]), and the `cap_count` cap handles from the
/// server's IPC buffer at word `MSG_CAP_HANDLES_WORD`.
///
/// Capabilities move from the server's `CSpace` to the caller's `CSpace`
/// all-or-nothing with the reply; a transfer refused after the caller was
/// claimed (a reply slot stale, repeated, or pinned by an in-flight revoke,
/// move, IPC capability transfer, or range split) wakes the caller with the synthetic
/// `IPC_REPLY_TRANSFER_FAILED` label and returns the error to the server. No
/// GRANT right check: the server is trusted by virtue of holding RECEIVE on the
/// endpoint. A reply to a fault-blocked caller moves no capability: its label
/// is the disposition, and a [`syscall::FAULT_REPLY_REDIRECT`] reply's one
/// capability names, in the server's `CSpace`, the endpoint the fault goes to
/// next ([`stage_redirect`]).
///
/// The reply binding is claimed before anything reads the caller: the won
/// claim is what keeps the caller's TCB live (its `wake_in_flight` pin waits
/// for this reply's wake), so every payload, capability, or destination
/// failure after it consumes the binding and wakes the caller with the
/// failure sentinel. With no caller bound, the payload and capability checks
/// still run, so their errors keep precedence over `InvalidCapability`
/// (core/kernel/docs/syscalls.md § `SYS_IPC_REPLY`).
#[cfg(not(test))]
pub fn sys_ipc_reply(tf: UserFrame) -> Result<u64, SyscallError>
{
    let label = tf.arg(0);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Seraph targets 64-bit only; usize == u64 on all supported targets"
    )]
    let data_count = (tf.arg(1) as usize).min(MSG_DATA_WORDS_MAX);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "Seraph targets 64-bit only; usize == u64 on all supported targets"
    )]
    let cap_count = (tf.arg(2) as usize).min(MSG_CAP_SLOTS_MAX);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb is the calling thread's valid TCB and tf its frame; no lock
    // is held. An owed caller is woken below.
    let Replied { caller, returned } =
        unsafe { deposit_reply(tf, tcb, label, data_count, cap_count) }?;

    // SAFETY: caller is pinned by the claim.
    debug_assert_eq!(unsafe { (*caller).magic }, crate::sched::thread::TCB_MAGIC);
    // The reply has given the caller back its turn; the server runs on, so
    // the wake is a WakerRuns one, unless the turn ran out and the caller goes
    // to the tail.
    let hint = match returned
    {
        crate::sched::turn::Returned::RanOut => crate::sched::WakeHint::None,
        crate::sched::turn::Returned::NotHeld | crate::sched::turn::Returned::InTime =>
        {
            crate::sched::WakeHint::WakerRuns
        }
    };
    // SAFETY: caller pinned by the claim, its deposit stamped, and this its
    // only wake; tcb is the running thread, the waker, which runs on.
    if unsafe { wake_replied(caller, tcb, hint) }
    {
        // The caller waits on this CPU at the server's rank or above: yield
        // to it, at the tail of the server's level.
        // SAFETY: syscall context, no lock held.
        unsafe { crate::sched::schedule(crate::sched::Requeue::Always) };
    }
    Ok(0)
}

/// The fault-reply path of [`deposit_reply`]: `caller` is a thread the
/// kernel parked `BlockedOnFault` by fault redirection, not a `SYS_IPC_CALL`
/// caller, and `server` won its reply claim.
///
/// The reply label alone carries the disposition (RESUME default, KILL
/// declines, FORWARD declines a VM-class delivery to the exception class and
/// is a KILL on any other, REDIRECT names the endpoint the fault goes to
/// next); no cap is moved, and the faulter's `CSpace` is not grown. A KILL or
/// FORWARD reply's data word 0, when sent, is the handler's decline reason: it
/// is deposited in the faulter's `ipc_msg`, which the won claim owns, for the
/// kill diagnostic or the forwarded message (docs/fault-handling.md § Reply);
/// an unreadable word deposits no reason rather than failing the reply. A
/// REDIRECT reply's one cap is resolved in `server`'s `CSpace`
/// ([`stage_redirect`]); a refusal takes the unhandled outcome and returns its
/// error. The outcome is recorded for the fault helper and the deposit
/// stamped; the faulter's wake is left to [`finish_reply`] and the syscall, as
/// a `SYS_IPC_CALL` caller's is, and it resumes in `fault_dispatch`, not with a syscall value.
/// The won `reply_tcb` CAS means no canceller also wakes the faulter, so
/// recording the outcome here is race-free.
///
/// # Errors
/// [`stage_redirect`]'s, for a refused REDIRECT reply, with the unhandled
/// outcome recorded and the deposit stamped; [`finish_reply`] then wakes the
/// faulter, as it wakes the caller of a failed `SYS_IPC_REPLY`, since the
/// syscall returns the error without a wake.
///
/// # Safety
/// `server` must be the calling thread's valid TCB and `tf` its frame, in
/// syscall context with no lock held; `caller` is the fault-blocked thread
/// whose reply claim it won inside `endpoint_reply`, pinned by that claim.
#[cfg(not(test))]
unsafe fn reply_to_fault(
    tf: UserFrame,
    server: *mut crate::sched::thread::ThreadControlBlock,
    caller: *mut crate::sched::thread::ThreadControlBlock,
    label: u64,
    data_count: usize,
    cap_count: usize,
) -> Result<(), SyscallError>
{
    let mut result = Ok(());
    let outcome = if label == syscall::FAULT_REPLY_REDIRECT
    {
        // SAFETY: the contract above, which is stage_redirect's.
        match unsafe { stage_redirect(tf, server, caller, data_count, cap_count) }
        {
            Ok(()) => crate::ipc::fault::FAULT_OUTCOME_REDIRECTED,
            Err(e) =>
            {
                result = Err(e);
                crate::ipc::fault::FAULT_OUTCOME_REDIRECT_REFUSED
            }
        }
    }
    else if label == syscall::FAULT_REPLY_KILL || label == syscall::FAULT_REPLY_FORWARD
    {
        // SAFETY: the contract above.
        unsafe { deposit_reply_word(tf, server, caller, label, 0, data_count) };
        // SAFETY: caller pinned by the won claim; fault_delivery_class was
        // written under its sched_lock when its delivery opened, before the
        // message this reply answers was sent.
        let class = usize::from(unsafe { (*caller).fault_delivery_class });
        if label == syscall::FAULT_REPLY_FORWARD && class == crate::ipc::fault::CLASS_VM
        {
            crate::ipc::fault::FAULT_OUTCOME_FORWARDED
        }
        else
        {
            crate::ipc::fault::FAULT_OUTCOME_DECLINED
        }
    }
    else
    {
        crate::ipc::fault::FAULT_OUTCOME_RESUME
    };
    // SAFETY: caller pinned by the claim.
    unsafe { &(*caller).fault_outcome }.store(outcome, core::sync::atomic::Ordering::Release);
    // SAFETY: caller pinned by the claim; the episode's exclusive claim is the
    // reply_tcb CAS won inside endpoint_reply.
    unsafe { crate::sched::thread::stamp_deposit_episode(caller) };
    result
}

/// Deposit a fault reply's `label` and its data word 0, when sent (from
/// `server`'s MR0 when `data_count` is at most `MSG_REGS_DATA_MAX`, from its
/// IPC buffer, when readable, otherwise), in `caller`'s `ipc_msg`, with
/// `badge`: the decline reason of a KILL or FORWARD reply, the word of a
/// REDIRECT. Written in place, so no staged `Message` adds to the reply
/// path's frame.
///
/// # Safety
/// `server` must be the calling thread's valid TCB and `tf` its frame;
/// `caller` is pinned by `server`'s won reply claim, which owns its `ipc_msg`
/// until the wake.
#[cfg(not(test))]
unsafe fn deposit_reply_word(
    tf: UserFrame,
    server: *mut crate::sched::thread::ThreadControlBlock,
    caller: *mut crate::sched::thread::ThreadControlBlock,
    label: u64,
    badge: u64,
    data_count: usize,
)
{
    // SAFETY: server is the running thread; ipc_buffer is written only by its
    // own SYS_IPC_BUFFER_SET.
    let buf = unsafe { (*server).ipc_buffer };
    // SAFETY: caller pinned by the won claim, which owns its ipc_msg until the
    // wake (contract).
    let deposit = unsafe { &mut (*caller).ipc_msg };
    deposit.begin(label, badge);
    if data_count == 0
    {
        return;
    }
    if data_count <= MSG_REGS_DATA_MAX
    {
        let [mr0, ..] = tf.msg_regs();
        deposit.set_data(&[mr0]);
        return;
    }
    // An unreadable word deposits no reason: a failed fill leaves the deposit
    // with no data word.
    // SAFETY: buf is a user IPC buffer VA or 0, read through copy_from_user
    // (read_ipc_buf's contract).
    let _ = deposit.fill_data(1, |word| unsafe { read_ipc_buf(buf, word) });
}

/// Start a reply with `label` and no badge in `into`'s `ipc_msg`, read the
/// reply's data words (from the server's message registers or its IPC
/// buffer, by their count: [`read_data_words`]) and its `cap_count`
/// capability handles (from its IPC buffer) into it, and pre-validate the
/// capability slots in the server's own `CSpace`.
///
/// # Errors
/// `read_data_words`' errors for the data words, `read_cap_handles`' for the
/// handles (`InvalidArgument` with no IPC buffer registered, `InvalidAddress`
/// when it is unmapped), and `prevalidate_sender_caps`' for the capability
/// slots: `prevalidate_transfer_slots`' errors, or `QuotaExceeded` when a
/// cap's object is at the reference ceiling.
///
/// # Safety
/// `server` must be the calling thread's valid TCB and `tf` its frame;
/// `into` a valid TCB whose `ipc_msg` the caller owns: `server` itself, or
/// the caller whose reply claim it won.
#[cfg(not(test))]
unsafe fn stage_reply_payload(
    tf: UserFrame,
    server: *mut crate::sched::thread::ThreadControlBlock,
    label: u64,
    data_count: usize,
    cap_count: usize,
    into: *mut crate::sched::thread::ThreadControlBlock,
) -> Result<(), SyscallError>
{
    // SAFETY: server is the running thread; ipc_buffer is written only by
    // its own SYS_IPC_BUFFER_SET.
    let buf = unsafe { (*server).ipc_buffer };
    // SAFETY: the caller owns into's ipc_msg (contract); the reads through
    // server below are of other fields.
    let msg = unsafe { &mut (*into).ipc_msg };
    msg.begin(label, 0);
    if data_count > 0
    {
        // SAFETY: tf is the server's own frame; buf is its IPC buffer VA or 0.
        msg.fill_data(data_count, |words| unsafe {
            read_data_words(tf, buf, words)
        })?;
    }
    if cap_count > 0
    {
        // SAFETY: buf validated by read_cap_handles.
        let handles = unsafe { read_cap_handles(buf, cap_count) }?;
        // SAFETY: server is the running thread's valid TCB (caller contract).
        let cspace = unsafe { (*server).cspace };
        let handles = leading(&handles, cap_count);
        // SAFETY: cspace is the running thread's bound CSpace, which outlives
        // the syscall, and no CSpace lock is held.
        unsafe { prevalidate_sender_caps(cspace, handles) }?;
        msg.set_caps(handles);
    }
    Ok(())
}

/// Stage a [`syscall::FAULT_REPLY_REDIRECT`] reply of `server` for the
/// fault-blocked `caller` whose reply claim it won: resolve the reply's one
/// capability handle to an Endpoint cap of `server`'s, of any rights, take a
/// reference on its endpoint into `caller`'s `fault_redirect`, and deposit
/// the cap's badge and the reply's data word 0 (when sent and readable) in
/// `caller`'s `ipc_msg`, for the faulter's next delivery pass
/// (docs/fault-handling.md § Reply). The cap stays in `server`'s `CSpace`.
///
/// # Errors
/// - `cap_count` other than one → [`SyscallError::InvalidArgument`].
/// - `read_cap_handles`' errors for the handle: `InvalidArgument` with no IPC
///   buffer registered, `InvalidAddress` when it is unmapped.
/// - A stale handle or a cap other than an Endpoint →
///   [`SyscallError::InvalidCapability`].
///
/// Nothing is deposited on an error.
///
/// # Safety
/// `server` must be the calling thread's valid TCB and `tf` its frame, in
/// syscall context with no lock held; `caller` is pinned by `server`'s won
/// reply claim, which owns its `ipc_msg` and `fault_redirect` until the wake.
#[cfg(not(test))]
unsafe fn stage_redirect(
    tf: UserFrame,
    server: *mut crate::sched::thread::ThreadControlBlock,
    caller: *mut crate::sched::thread::ThreadControlBlock,
    data_count: usize,
    cap_count: usize,
) -> Result<(), SyscallError>
{
    if cap_count != 1
    {
        return Err(SyscallError::InvalidArgument);
    }
    // SAFETY: server is the running thread; ipc_buffer is written only by its
    // own SYS_IPC_BUFFER_SET.
    let buf = unsafe { (*server).ipc_buffer };
    // SAFETY: buf validated by read_cap_handles.
    let [handle, ..] = unsafe { read_cap_handles(buf, 1) }?;
    // SAFETY: server is the running thread's valid TCB (contract).
    let cspace = unsafe { (*server).cspace };
    // SAFETY: cspace is the running thread's bound CSpace, which outlives the
    // syscall; syscall context with no lock held (contract).
    let cap = unsafe { lookup_cap(cspace, handle, EpRights::NONE) }?;
    let ep = cap
        .object
        .ok_or(SyscallError::InvalidCapability)?
        .cast::<crate::cap::object::EndpointObject>();
    // The field's own reference, taken while the lookup's pin holds the
    // endpoint; one per thread, so bounded (KernelObjectHeader::inc_ref).
    // SAFETY: ep is the Endpoint object the lookup pinned, live while `cap`
    // lives; the header is at offset 0.
    unsafe { ep.as_ref() }.header.inc_ref();

    // SAFETY: server and caller as this fn's contract states.
    unsafe {
        deposit_reply_word(
            tf,
            server,
            caller,
            syscall::FAULT_REPLY_REDIRECT,
            cap.badge,
            data_count,
        );
    }
    // SAFETY: caller pinned by the won claim, which owns its fault_redirect
    // until the wake (contract); the field is atomic.
    let prior = unsafe { &(*caller).fault_redirect }
        .swap(ep.as_ptr(), core::sync::atomic::Ordering::Release);
    debug_assert!(
        prior.is_null(),
        "sys_ipc_reply: fault_redirect set while a delivery was in flight"
    );
    // The lookup's pin is released here, with no lock held; the field's
    // reference keeps the endpoint.
    drop(cap);
    Ok(())
}

/// `SYS_NOTIFICATION_SEND` (3): OR bits into a notification object.
///
/// arg0 = notification cap index, arg1 = bits to send (must be non-zero).
#[cfg(not(test))]
pub fn sys_notification_send(tf: UserFrame) -> Result<u64, SyscallError>
{
    let sig_idx = tf.arg(0);
    let bits = tf.arg(1);

    if bits == 0
    {
        return Err(SyscallError::InvalidArgument);
    }

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let cspace_ptr = unsafe { (*tcb).cspace };
    // SAFETY: cspace_ptr validated above.
    let slot = unsafe { lookup_cap(cspace_ptr, sig_idx, NtfRights::NOTIFY) }?;

    // SAFETY: slot validated; object pointer is valid Notification.
    let sig_state = unsafe {
        let obj_ptr = slot.object.ok_or(SyscallError::InvalidCapability)?.as_ptr();
        let sig_obj = obj_ptr.cast::<crate::cap::object::NotificationObject>();
        (*sig_obj).state
    };

    // SAFETY: sig_state extracted from validated Notification object.
    let woken = unsafe { crate::ipc::notification::notification_send(sig_state, bits) };

    if let Some(waiter) = woken
    {
        debug_assert!(
            // SAFETY: waiter returned by notification_send; is valid TCB.
            unsafe { (*waiter).magic } == crate::sched::thread::TCB_MAGIC,
            "sys_notification_send: woken waiter magic corrupt"
        );
        // SAFETY: waiter returned by notification_send; is valid TCB.
        let target_cpu = unsafe { crate::sched::select_target_cpu(waiter) };
        debug_assert!(
            target_cpu < crate::sched::MAX_CPUS,
            "sys_notification_send: target_cpu {target_cpu} out of range"
        );
        // SAFETY: waiter is a valid TCB; target_cpu came from
        // select_target_cpu.
        unsafe { crate::sched::enqueue_and_wake(waiter, target_cpu) };
    }

    Ok(0)
}

/// `SYS_NOTIFICATION_WAIT` (4): block until a notification bit is set, then return the bits.
///
/// arg0 = notification cap index (WAIT right).
/// arg1 = `timeout_ms`. `0` blocks indefinitely. [`syscall::WAIT_TRY_ONCE`]
///        (`u64::MAX`) never blocks: it takes the pending bits, or returns
///        `WouldBlock` when none are pending. Any other value blocks until
///        bits are delivered *or* `timeout_ms` milliseconds have elapsed.
///
/// On success returns `0` in rax/a0 and the bitmask in the secondary return
/// register (rdx/a1). A notification wake always carries non-zero bits because
/// `notification_send` rejects zero-bit sends. A `0` bitmask with a `0` status
/// means the wait's timeout elapsed. A stop of the caller, or the destruction of the
/// notification while the caller is parked, returns `Interrupted`. The split
/// is required because the bitmask is an unrestricted `u64`: an in-band
/// encoding via `cast_signed` would alias bit-63-set payloads with the
/// dispatcher's negative-Err codes. Same register layout as `sys_event_recv`;
/// see that handler for the broader pattern.
///
/// Several threads may wait; they queue in arrival order and each delivery
/// wakes the longest-waiting one (a wait that enters while bits are pending
/// takes them at once).
#[cfg(not(test))]
pub fn sys_notification_wait(tf: UserFrame) -> Result<u64, SyscallError>
{
    let sig_idx = tf.arg(0);
    let timeout_ms = tf.arg(1);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let cspace_ptr = unsafe { (*tcb).cspace };
    // SAFETY: cspace_ptr validated above.
    let slot = unsafe { lookup_cap(cspace_ptr, sig_idx, NtfRights::WAIT) }?;

    // SAFETY: slot validated; object pointer is valid Notification.
    let sig_state = unsafe {
        let obj_ptr = slot.object.ok_or(SyscallError::InvalidCapability)?.as_ptr();
        let sig_obj = obj_ptr.cast::<crate::cap::object::NotificationObject>();
        (*sig_obj).state
    };

    if timeout_ms == syscall::WAIT_TRY_ONCE
    {
        // SAFETY: sig_state extracted from the Notification object `slot` pins.
        let bits = unsafe { crate::ipc::notification::notification_try_wait(sig_state) };
        if bits == 0
        {
            return Err(SyscallError::WouldBlock);
        }
        tf.set_ipc_return(0, bits);
        return Ok(0);
    }

    // Open the park episode before the caller can be queued as a waiter.
    // SAFETY: tcb is the running caller, not yet claimable.
    unsafe { crate::sched::thread::open_park_episode(tcb) };

    // A timed wait is armed on the sleep list inside notification_wait's
    // sig.lock critical section, so the syscall never locks the notification
    // again once the caller is a claimable waiter.
    let deadline = if timeout_ms == 0
    {
        0
    }
    else
    {
        crate::sched::sleep_deadline_after_ms(timeout_ms)
    };
    // SAFETY: sig_state extracted from validated Notification object.
    let result = unsafe { crate::ipc::notification::notification_wait(sig_state, tcb, deadline) };

    if let Ok(bits) = result
    {
        // Bits were already set; deliver the bitmask in the secondary
        // register.
        tf.set_ipc_return(0, bits);
        return Ok(0);
    }

    // Release the notification pin before parking (the pin-before-park rule
    // of `PinnedCap`); the notification's dealloc drain claims this waiter if
    // this was the last reference.
    drop(slot);

    // Yield CPU.
    // SAFETY: scheduler initialized; called from syscall context.
    unsafe {
        crate::sched::schedule(crate::sched::Requeue::IfRunnable);
    }

    // A cancellation claim (stop while parked, or a stop that won against the
    // park commit) stamped the episode INTERRUPTED, and the timer's expiry
    // stamped it TIMED_OUT; consume the stamp before reading the deposit —
    // the resume otherwise surfaces a stale 0-bits success.
    // SAFETY: tcb still valid after resume.
    let cancel = unsafe { crate::sched::thread::consume_park_cancel(tcb) };
    debug_assert!(
        cancel != crate::sched::thread::ParkCancel::NoReceiver,
        "sys_notification_wait: NO_RECEIVER stamped on a notification park"
    );
    if cancel == crate::sched::thread::ParkCancel::Interrupted
    {
        // SAFETY: tcb validated above.
        unsafe {
            (*tcb).wakeup_value = 0;
        }
        return Err(SyscallError::Interrupted);
    }

    // On resume, either `notification_send` stored delivered bits in
    // wakeup_value, or the timer's expiry claimed the park and stamped it
    // TIMED_OUT, depositing nothing: a timeout returns success with no bits
    // (`notification_send` rejects zero-bit sends, so 0 bits is never a
    // delivery). Both paths remove any sleep-list entry (and its deadline) as
    // part of claiming the wake.
    let bits = if cancel == crate::sched::thread::ParkCancel::TimedOut
    {
        0
    }
    else
    {
        // SAFETY: tcb still valid after resume; wakeup_value set by the waker.
        unsafe { (*tcb).wakeup_value }
    };
    // SAFETY: tcb validated above.
    unsafe {
        (*tcb).wakeup_value = 0;
    }
    tf.set_ipc_return(0, bits);
    Ok(0)
}

// ── Event Queue handlers ──────────────────────────────────────────────────────

/// `SYS_EVENT_POST` (5): append a two-word entry to an event queue (non-blocking).
///
/// arg0 = event queue cap index (must have POST right).
/// arg1 = payload word of the entry.
/// arg2 = tag word of the entry.
///
/// Returns `SyscallError::QueueFull` if the queue is at capacity.
/// Any `u64` in either word, 0 included, is valid; there is no zero check.
#[cfg(not(test))]
pub fn sys_event_post(tf: UserFrame) -> Result<u64, SyscallError>
{
    let eq_idx = tf.arg(0);
    let entry = crate::ipc::event_queue::EventEntry {
        payload: tf.arg(1),
        tag: tf.arg(2),
    };

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let cspace_ptr = unsafe { (*tcb).cspace };
    // SAFETY: cspace_ptr validated above.
    let slot = unsafe { lookup_cap(cspace_ptr, eq_idx, EqRights::POST) }?;

    // SAFETY: slot validated; object pointer is valid EventQueue.
    let eq_state = unsafe {
        let obj_ptr = slot.object.ok_or(SyscallError::InvalidCapability)?.as_ptr();
        let eq_obj = obj_ptr.cast::<crate::cap::object::EventQueueObject>();
        (*eq_obj).state
    };

    // SAFETY: eq_state extracted from validated EventQueue object.
    let result = unsafe { crate::ipc::event_queue::event_queue_post(eq_state, entry) };

    match result
    {
        Ok(Some(woken)) =>
        {
            // A waiter was woken; enqueue it.
            // SAFETY: woken returned by event_queue_post; is valid TCB.
            debug_assert_eq!(unsafe { (*woken).magic }, crate::sched::thread::TCB_MAGIC);
            // SAFETY: woken returned by event_queue_post; is valid TCB.
            let target_cpu = unsafe { crate::sched::select_target_cpu(woken) };
            debug_assert!(target_cpu < crate::sched::MAX_CPUS);
            // SAFETY: woken is a valid TCB; target_cpu came from
            // select_target_cpu.
            unsafe { crate::sched::enqueue_and_wake(woken, target_cpu) };
            Ok(0)
        }
        Ok(None) => Ok(0),
        Err(()) => Err(SyscallError::QueueFull),
    }
}

/// `SYS_EVENT_RECV` (6): dequeue the next entry from an event queue.
///
/// arg0 = event queue cap index (must have RECV right).
/// arg1 = `timeout_ms`:
///        - `0` blocks indefinitely until a post arrives.
///        - `u64::MAX` is non-blocking try-once: returns `WouldBlock`
///          immediately if the queue is empty. Never parks the caller —
///          a single dequeue attempt under the queue lock via `event_queue_try_recv`;
///          the caller is never registered as a waiter and never enters
///          the scheduler.
///        - `1 .. u64::MAX-1` blocks until a post arrives or the timeout
///          elapses, whichever comes first. On timeout returns `WouldBlock`
///          (same code as the try-once-empty case — both mean "no payload
///          available").
///
/// On success returns `0` in rax/a0, the entry's payload word in the secondary
/// return register (rdx/a1), and its tag word in the tertiary one (rsi/a2).
/// The disambiguation between "data wake" and "timer wake" uses the park's
/// disposition (`PARK_DISPOSITION_TIMED_OUT`, stamped by the timer's expiry)
/// rather than an in-band sentinel on `wakeup_value`, because event payloads
/// may be any `u64` including 0. A stop of the caller, or the
/// destruction of the event queue while the caller is parked, returns
/// `Interrupted`. Blocked receivers queue in arrival order and each post wakes
/// the longest-waiting one (the try-once form never waits).
#[cfg(not(test))]
pub fn sys_event_recv(tf: UserFrame) -> Result<u64, SyscallError>
{
    let eq_idx = tf.arg(0);
    let timeout_ms = tf.arg(1);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let cspace_ptr = unsafe { (*tcb).cspace };
    // SAFETY: cspace_ptr validated above.
    let slot = unsafe { lookup_cap(cspace_ptr, eq_idx, EqRights::RECV) }?;

    // SAFETY: slot validated; object pointer is valid EventQueue.
    let eq_state = unsafe {
        let obj_ptr = slot.object.ok_or(SyscallError::InvalidCapability)?.as_ptr();
        let eq_obj = obj_ptr.cast::<crate::cap::object::EventQueueObject>();
        (*eq_obj).state
    };

    // Non-blocking try-once: a single ring dequeue under eq.lock. A non-blocking
    // poll must never make the caller wakeable: no `eq.waiters` publish, no
    // `Blocked` commit, no `schedule()` (#352).
    if timeout_ms == u64::MAX
    {
        // SAFETY: eq_state extracted from a validated EventQueue object.
        return match unsafe { crate::ipc::event_queue::event_queue_try_recv(eq_state) }
        {
            Some(entry) =>
            {
                set_event_return(tf, entry);
                Ok(0)
            }
            None => Err(SyscallError::WouldBlock),
        };
    }

    // Open the park episode before the caller can be queued as a waiter.
    // SAFETY: tcb is the running caller, not yet claimable.
    unsafe { crate::sched::thread::open_park_episode(tcb) };

    // A bounded wait is armed on the sleep list inside event_queue_recv's
    // eq.lock critical section, so the syscall never locks the queue again
    // once the caller is a claimable waiter.
    let deadline = if timeout_ms == 0
    {
        0
    }
    else
    {
        crate::sched::sleep_deadline_after_ms(timeout_ms)
    };
    // SAFETY: eq_state extracted from validated EventQueue object.
    let result = unsafe { crate::ipc::event_queue::event_queue_recv(eq_state, tcb, deadline) };

    if let Ok(entry) = result
    {
        // Entry available immediately; deliver it in the return registers.
        set_event_return(tf, entry);
        return Ok(0);
    }

    // Queue was empty; `event_queue_recv` queued `tcb` on `eq.waiters` (or a
    // stop/wake_pending refusal rolled the park back — both outcomes resolve
    // through `schedule()` below).

    // Release the event-queue pin before parking (the pin-before-park rule
    // of `PinnedCap`); the queue's dealloc drain claims this waiter if this
    // was the last reference.
    drop(slot);

    // Yield CPU.
    // SAFETY: scheduler initialized; called from syscall context.
    unsafe {
        crate::sched::schedule(crate::sched::Requeue::IfRunnable);
    }

    // A cancellation claim stamped the episode INTERRUPTED, and the timer's
    // expiry stamped it TIMED_OUT; consume the stamp before the deposit read
    // so a cancelled or expired timed wait never returns a stale payload.
    // SAFETY: tcb still valid after resume.
    let cancel = unsafe { crate::sched::thread::consume_park_cancel(tcb) };
    debug_assert!(
        cancel != crate::sched::thread::ParkCancel::NoReceiver,
        "sys_event_recv: NO_RECEIVER stamped on an event-queue park"
    );

    // On resume, exactly one of three outcomes: `event_queue_post` stored an
    // entry in `wakeup_value` and `wakeup_tag`, a cancellation stamped
    // INTERRUPTED, or the timer's expiry stamped TIMED_OUT. The claim of each
    // removes any sleep-list entry (and its deadline).
    // SAFETY: tcb still valid after resume; the waker's writes precede the
    // wake.
    let payload = unsafe { (*tcb).wakeup_value };
    // SAFETY: as for wakeup_value above.
    let tag = unsafe { (*tcb).wakeup_tag };
    let entry = crate::ipc::event_queue::EventEntry { payload, tag };
    // SAFETY: tcb still valid after resume; the resuming syscall clears its
    // wake fields with no lock, before the thread can park again (the fields'
    // ownership rule).
    unsafe { (*tcb).wakeup_value = 0 };
    // SAFETY: as for wakeup_value above.
    unsafe { (*tcb).wakeup_tag = 0 };

    match cancel
    {
        crate::sched::thread::ParkCancel::Interrupted => Err(SyscallError::Interrupted),
        crate::sched::thread::ParkCancel::TimedOut => Err(SyscallError::WouldBlock),
        crate::sched::thread::ParkCancel::None | crate::sched::thread::ParkCancel::NoReceiver =>
        {
            set_event_return(tf, entry);
            Ok(0)
        }
    }
}

/// Write a received event entry into `SYS_EVENT_RECV`'s return registers:
/// the payload word secondary (rdx/a1), the tag word tertiary (rsi/a2).
#[cfg(not(test))]
fn set_event_return(tf: UserFrame, entry: crate::ipc::event_queue::EventEntry)
{
    tf.set_ipc_return_with_badge(0, entry.payload, entry.tag);
}

// ── Wait Set handlers ─────────────────────────────────────────────────────────

/// `SYS_WAIT_SET_ADD` (26): register a source in a wait set.
///
/// arg0 = wait set cap index (must have MODIFY right).
/// arg1 = source cap index (Endpoint with RECEIVE, Notification with WAIT, or
///        `EventQueue` with RECV).
/// arg2 = caller-chosen opaque u64 badge (returned by `SYS_WAIT_SET_WAIT`
///        when this source fires).
///
/// Returns `SyscallError::InvalidArgument` if the wait set is full
/// or the source is already registered in a wait set.
#[cfg(not(test))]
#[expect(
    clippy::too_many_lines,
    reason = "this function performs a single logical operation (cap resolution + wait set \
              registration) that requires dispatching over three source types; splitting it would \
              obscure the all-or-nothing atomicity contract"
)]
pub fn sys_wait_set_add(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::ipc::wait_set::WaitSetSourceTag;

    let ws_idx = tf.arg(0);
    let src_handle = tf.arg(1);
    let badge = tf.arg(2);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let cspace_ptr = unsafe { (*tcb).cspace };

    // Look up wait set cap.
    // SAFETY: cspace_ptr validated above.
    let ws_slot = unsafe { lookup_cap(cspace_ptr, ws_idx, WsRights::MODIFY) }?;
    // SAFETY: ws_slot validated; object pointer is valid WaitSet.
    let ws_state = unsafe {
        let obj_ptr = ws_slot
            .object
            .ok_or(SyscallError::InvalidCapability)?
            .as_ptr();
        let ws_obj = obj_ptr.cast::<crate::cap::object::WaitSetObject>();
        (*ws_obj).state
    };

    // Look up source cap — accept Endpoint, Notification, or EventQueue — and
    // pin it for the registration. Wait-set membership then owns its own +1
    // reference on the source's header (the inc_ref below, matched by the
    // dec_ref in `sys_wait_set_remove` and `wait_set_drop`), which keeps the
    // source alive while any member references it.
    // SAFETY: cspace_ptr is the running thread's bound CSpace; no lock held.
    let src = unsafe { super::pin_slot(cspace_ptr, src_handle) }?;
    // SAFETY: src pins the object it names.
    let (source_ptr, source_tag, source_header, member_right) = unsafe { wait_set_source(&src) }?;
    // The member right is folded into the source pointers as data, from the
    // rights hidden at resolution, so a path past a mispredicted refusal
    // reaches null.
    let held = src.rights_mask(member_right);
    let source_ptr = nospec::select_ptr(held, source_ptr, core::ptr::null_mut());
    let source_header = nospec::select_ptr(held, source_header, core::ptr::null_mut());
    if !src.rights.contains(member_right)
    {
        return Err(SyscallError::InsufficientRights);
    }

    // Hold source.lock outer for the entire registration sequence:
    // duplicate-registration check, waitset_add (which takes ws.lock
    // INNER — see WaitSetState::lock for the ordering rationale), the
    // back-pointer write, and the +1 inc_ref on the source's header must
    // all be atomic from the source's perspective. Otherwise notification_send
    // / event_queue_post / endpoint_call could read a partially-installed
    // back-pointer and call into waitset_notify with an unregistered
    // member, or skip the notify when the source is in fact ready.
    //
    // Lock acquired and released for each branch; a shared helper is not used
    // because the source types differ and the field accesses do not share a
    // trait. Each arm casts `source_ptr` selected by its own tag
    // (`PinnedCap::tag_mask`), so an arm a mispredicted match reaches casts
    // null, never a state of another type; the arm's tag is the slot's, so the
    // select returns `source_ptr` itself, the state of the source `src` pins.
    let member_idx_result = match source_tag
    {
        WaitSetSourceTag::Endpoint =>
        {
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "kernel allocator guarantees object alignment"
            )]
            let ep = nospec::select_ptr(
                src.tag_mask(CapTag::Endpoint),
                source_ptr,
                core::ptr::null_mut(),
            )
            .cast::<crate::ipc::endpoint::EndpointState>();
            // SAFETY: ep is the state of the Endpoint `src` pins.
            let lock = unsafe { &(*ep).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: ep is live (as above), and its held lock serialises
            // wait_set.
            let res = if unsafe { (*ep).wait_set }.is_null()
            {
                // SAFETY: ws_state is the state of the WaitSet `ws_slot` pins
                // and source_ptr that of the source `src` pins; the source's
                // lock is held and no scheduler lock.
                match unsafe {
                    crate::ipc::wait_set::waitset_add(ws_state, source_ptr, source_tag, badge)
                }
                {
                    Ok(idx) =>
                    {
                        #[expect(
                            clippy::multiple_unsafe_ops_per_block,
                            reason = "both writes are to ep fields its held lock serialises"
                        )]
                        // SAFETY: ep is live (as above), and its held lock
                        // serialises the wait-set back-pointer fields.
                        unsafe {
                            (*ep).wait_set = ws_state.cast::<u8>();
                            (*ep).wait_set_member_idx = idx;
                        }
                        // +1 cap-level ref pins this source for as long
                        // as the wait set holds the member.
                        // SAFETY: source_header is the header of the source
                        // `src` pins.
                        unsafe { (*source_header).inc_ref() };
                        Ok(idx)
                    }
                    Err(()) => Err(SyscallError::InvalidArgument),
                }
            }
            else
            {
                Err(SyscallError::InvalidArgument)
            };
            // SAFETY: ep is live (as above).
            let lock = unsafe { &(*ep).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            res
        }
        WaitSetSourceTag::Notification =>
        {
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "kernel allocator guarantees object alignment"
            )]
            let sig = nospec::select_ptr(
                src.tag_mask(CapTag::Notification),
                source_ptr,
                core::ptr::null_mut(),
            )
            .cast::<crate::ipc::notification::NotificationState>();
            // SAFETY: sig is the state of the Notification `src` pins.
            let lock = unsafe { &(*sig).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: sig is live (as above), and its held lock serialises
            // wait_set.
            let res = if unsafe { (*sig).wait_set }.is_null()
            {
                // Publish the observer before waitset_add reads `bits`
                // (Dekker add half, pairing with the fence in
                // notification_send; core/kernel/docs/scheduling-internals.md
                // § Atomic Ordering Invariants). Either the add's readiness
                // check sees a concurrent send's bits, or that send sees
                // has_observer == 1, waits on sig.lock until this
                // registration is complete, and reaches waitset_notify.
                // SAFETY: sig is live (as above).
                unsafe { &(*sig).has_observer }.store(1, core::sync::atomic::Ordering::Relaxed);
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                // SAFETY: ws_state is the state of the WaitSet `ws_slot` pins
                // and source_ptr that of the source `src` pins; the source's
                // lock is held and no scheduler lock.
                if let Ok(idx) = unsafe {
                    crate::ipc::wait_set::waitset_add(ws_state, source_ptr, source_tag, badge)
                }
                {
                    #[expect(
                        clippy::multiple_unsafe_ops_per_block,
                        reason = "both writes are to sig fields its held lock serialises"
                    )]
                    // SAFETY: sig is live (as above), and its held lock
                    // serialises the wait-set back-pointer fields.
                    unsafe {
                        (*sig).wait_set = ws_state.cast::<u8>();
                        (*sig).wait_set_member_idx = idx;
                    }
                    // SAFETY: source_header is the header of the source `src`
                    // pins.
                    unsafe { (*source_header).inc_ref() };
                    Ok(idx)
                }
                else
                {
                    // No member was installed: has_observer again
                    // reflects the direct waiters alone.
                    // SAFETY: sig is live (as above), and its held lock
                    // serialises the waiters and wait_set fields it reads.
                    unsafe { (*sig).refresh_observer() };
                    Err(SyscallError::InvalidArgument)
                }
            }
            else
            {
                Err(SyscallError::InvalidArgument)
            };
            // SAFETY: sig is live (as above).
            let lock = unsafe { &(*sig).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            res
        }
        WaitSetSourceTag::EventQueue =>
        {
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "kernel allocator guarantees object alignment"
            )]
            let eq = nospec::select_ptr(
                src.tag_mask(CapTag::EventQueue),
                source_ptr,
                core::ptr::null_mut(),
            )
            .cast::<crate::ipc::event_queue::EventQueueState>();
            // SAFETY: eq is the state of the EventQueue `src` pins.
            let lock = unsafe { &(*eq).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: eq is live (as above), and its held lock serialises
            // wait_set.
            let res = if unsafe { (*eq).wait_set }.is_null()
            {
                // SAFETY: ws_state is the state of the WaitSet `ws_slot` pins
                // and source_ptr that of the source `src` pins; the source's
                // lock is held and no scheduler lock.
                match unsafe {
                    crate::ipc::wait_set::waitset_add(ws_state, source_ptr, source_tag, badge)
                }
                {
                    Ok(idx) =>
                    {
                        #[expect(
                            clippy::multiple_unsafe_ops_per_block,
                            reason = "both writes are to eq fields its held lock serialises"
                        )]
                        // SAFETY: eq is live (as above), and its held lock
                        // serialises the wait-set back-pointer fields.
                        unsafe {
                            (*eq).wait_set = ws_state.cast::<u8>();
                            (*eq).wait_set_member_idx = idx;
                        }
                        // SAFETY: source_header is the header of the source
                        // `src` pins.
                        unsafe { (*source_header).inc_ref() };
                        Ok(idx)
                    }
                    Err(()) => Err(SyscallError::InvalidArgument),
                }
            }
            else
            {
                Err(SyscallError::InvalidArgument)
            };
            // SAFETY: eq is live (as above).
            let lock = unsafe { &(*eq).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            res
        }
    };
    member_idx_result?;

    Ok(0)
}

/// Resolve a pinned wait-set source capability (Endpoint, Notification, or
/// `EventQueue`) to its state pointer, its source tag, its wrapper header
/// (the header sits at offset 0 of each `#[repr(C)]` source wrapper), and the
/// right a member registration requires on it (`RECEIVE`, `WAIT`, or `RECV`).
///
/// # Errors
/// `InvalidCapability` for any other capability type.
///
/// # Safety
/// `src` pins the object it names, which is live for the call.
#[cfg(not(test))]
unsafe fn wait_set_source(
    src: &super::PinnedCap,
) -> Result<
    (
        *mut u8,
        crate::ipc::wait_set::WaitSetSourceTag,
        *mut crate::cap::object::KernelObjectHeader,
        crate::cap::slot::Rights,
    ),
    SyscallError,
>
{
    use crate::ipc::wait_set::WaitSetSourceTag;

    if src.object.is_none()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // Each arm reads `src.object_of(<its tag>)`, the object selected by the
    // tag as data, so an arm a mispredicted tag match reaches reads through
    // null, never an object of another type.
    let (state, tag, header, right) = match src.tag
    {
        CapTag::Endpoint =>
        {
            let header = src.object_of(CapTag::Endpoint);
            (
                // SAFETY: src pins the object (contract) and the arm's tag
                // names the wrapper type, whose `state` field is read; the
                // arm's tag is the slot's, so `object_of` returns the pinned
                // object.
                unsafe { (*header.cast::<crate::cap::object::EndpointObject>()).state }
                    .cast::<u8>(),
                WaitSetSourceTag::Endpoint,
                header,
                EpRights::RECEIVE.erase(),
            )
        }
        CapTag::Notification =>
        {
            let header = src.object_of(CapTag::Notification);
            (
                // SAFETY: as in the Endpoint arm.
                unsafe { (*header.cast::<crate::cap::object::NotificationObject>()).state }
                    .cast::<u8>(),
                WaitSetSourceTag::Notification,
                header,
                NtfRights::WAIT.erase(),
            )
        }
        CapTag::EventQueue =>
        {
            let header = src.object_of(CapTag::EventQueue);
            (
                // SAFETY: as in the Endpoint arm.
                unsafe { (*header.cast::<crate::cap::object::EventQueueObject>()).state }
                    .cast::<u8>(),
                WaitSetSourceTag::EventQueue,
                header,
                EqRights::RECV.erase(),
            )
        }
        CapTag::Null
        | CapTag::Memory
        | CapTag::AddressSpace
        | CapTag::Interrupt
        | CapTag::Mmio
        | CapTag::Thread
        | CapTag::CSpace
        | CapTag::WaitSet
        | CapTag::IoPort
        | CapTag::SchedControl
        | CapTag::SbiControl
        | CapTag::EntropyControl
        | CapTag::KernelLog
        | CapTag::PmuControl => return Err(SyscallError::InvalidCapability),
    };
    Ok((state, tag, header, right))
}

/// `SYS_WAIT_SET_REMOVE` (27): unregister a source from a wait set.
///
/// arg0 = wait set cap index (must have MODIFY right).
/// arg1 = source cap index (same cap used to add).
///
/// Clears the back-pointer on the source. Stale entries for the removed
/// member are silently skipped by subsequent `SYS_WAIT_SET_WAIT` calls.
#[cfg(not(test))]
#[expect(
    clippy::too_many_lines,
    reason = "one logical operation (cap resolution plus the per-source back-pointer clear under \
              the documented lock order) whose source arms share the lock bookkeeping"
)]
pub fn sys_wait_set_remove(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::ipc::wait_set::WaitSetSourceTag;

    let ws_idx = tf.arg(0);
    let src_handle = tf.arg(1);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let cspace_ptr = unsafe { (*tcb).cspace };

    // Look up wait set.
    // SAFETY: cspace_ptr validated above.
    let ws_slot = unsafe { lookup_cap(cspace_ptr, ws_idx, WsRights::MODIFY) }?;
    // SAFETY: ws_slot validated; object pointer is valid WaitSet.
    let ws_state = unsafe {
        let obj_ptr = ws_slot
            .object
            .ok_or(SyscallError::InvalidCapability)?
            .as_ptr();
        let ws_obj = obj_ptr.cast::<crate::cap::object::WaitSetObject>();
        (*ws_obj).state
    };

    // Look up source to get its raw state pointer and wrapper header, pinned
    // for the call. The header is needed for the `-1 dec_ref` that pairs with
    // `sys_wait_set_add`'s `inc_ref`; it is performed under source.lock
    // together with the back-pointer clear so a single critical section
    // detaches the member from every wait-set observation path.
    // SAFETY: cspace_ptr is the running thread's bound CSpace; no lock held.
    let src = unsafe { super::pin_slot(cspace_ptr, src_handle) }?;
    // SAFETY: src pins the object it names.
    let (source_ptr, source_tag, source_header, _) = unsafe { wait_set_source(&src) }?;

    // Hold source.lock outer for waitset_remove (ws.lock INNER), the
    // back-pointer clear, and the dec_ref of the wait-set's +1 reference,
    // mirroring the lock order in sys_wait_set_add. `src` pins the source
    // for the call, so the membership's reference is never the last one here:
    // the source is freed, if at all, when the pin drops after the unlock.
    //
    // Each arm casts `source_ptr` selected by its own tag, as in
    // `sys_wait_set_add`, so its state pointer is that of the source `src`
    // pins.
    let remove_result = match source_tag
    {
        WaitSetSourceTag::Endpoint =>
        {
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "kernel allocator guarantees object alignment"
            )]
            let ep = nospec::select_ptr(
                src.tag_mask(CapTag::Endpoint),
                source_ptr,
                core::ptr::null_mut(),
            )
            .cast::<crate::ipc::endpoint::EndpointState>();
            // SAFETY: ep is the state of the Endpoint `src` pins.
            let lock = unsafe { &(*ep).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: ws_state is the state of the WaitSet `ws_slot` pins; the
            // source's lock is held and no scheduler lock.
            let res = unsafe { crate::ipc::wait_set::waitset_remove(ws_state, source_ptr) };
            if res.is_ok()
            {
                #[expect(
                    clippy::multiple_unsafe_ops_per_block,
                    reason = "both writes are to ep fields its held lock serialises"
                )]
                // SAFETY: ep is live (as above), and its held lock serialises
                // the wait-set back-pointer fields.
                unsafe {
                    (*ep).wait_set = core::ptr::null_mut();
                    (*ep).wait_set_member_idx = 0;
                }
                // SAFETY: source_header is the header of the source `src` pins.
                let remaining = unsafe { (*source_header).dec_ref() };
                debug_assert!(
                    remaining > 0,
                    "wait-set dec_ref drained source under the call's `src` pin"
                );
            }
            // SAFETY: ep is live (as above).
            let lock = unsafe { &(*ep).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            res
        }
        WaitSetSourceTag::Notification =>
        {
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "kernel allocator guarantees object alignment"
            )]
            let sig = nospec::select_ptr(
                src.tag_mask(CapTag::Notification),
                source_ptr,
                core::ptr::null_mut(),
            )
            .cast::<crate::ipc::notification::NotificationState>();
            // SAFETY: sig is the state of the Notification `src` pins.
            let lock = unsafe { &(*sig).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: ws_state is the state of the WaitSet `ws_slot` pins; the
            // source's lock is held and no scheduler lock.
            let res = unsafe { crate::ipc::wait_set::waitset_remove(ws_state, source_ptr) };
            if res.is_ok()
            {
                #[expect(
                    clippy::multiple_unsafe_ops_per_block,
                    reason = "every access is to sig fields its held lock serialises"
                )]
                // SAFETY: sig is live (as above), and its held lock serialises
                // the wait-set back-pointer fields and the waiters
                // refresh_observer reads.
                unsafe {
                    (*sig).wait_set = core::ptr::null_mut();
                    (*sig).wait_set_member_idx = 0;
                    // Keep has_observer set only while a direct waiter is queued.
                    (*sig).refresh_observer();
                }
                // SAFETY: source_header is the header of the source `src` pins.
                let remaining = unsafe { (*source_header).dec_ref() };
                debug_assert!(
                    remaining > 0,
                    "wait-set dec_ref drained source under the call's `src` pin"
                );
            }
            // SAFETY: sig is live (as above).
            let lock = unsafe { &(*sig).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            res
        }
        WaitSetSourceTag::EventQueue =>
        {
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "kernel allocator guarantees object alignment"
            )]
            let eq = nospec::select_ptr(
                src.tag_mask(CapTag::EventQueue),
                source_ptr,
                core::ptr::null_mut(),
            )
            .cast::<crate::ipc::event_queue::EventQueueState>();
            // SAFETY: eq is the state of the EventQueue `src` pins.
            let lock = unsafe { &(*eq).lock };
            // SAFETY: lock_raw pairs with the unlock_raw below.
            let saved = unsafe { lock.lock_raw() };
            // SAFETY: ws_state is the state of the WaitSet `ws_slot` pins; the
            // source's lock is held and no scheduler lock.
            let res = unsafe { crate::ipc::wait_set::waitset_remove(ws_state, source_ptr) };
            if res.is_ok()
            {
                #[expect(
                    clippy::multiple_unsafe_ops_per_block,
                    reason = "both writes are to eq fields its held lock serialises"
                )]
                // SAFETY: eq is live (as above), and its held lock serialises
                // the wait-set back-pointer fields.
                unsafe {
                    (*eq).wait_set = core::ptr::null_mut();
                    (*eq).wait_set_member_idx = 0;
                }
                // SAFETY: source_header is the header of the source `src` pins.
                let remaining = unsafe { (*source_header).dec_ref() };
                debug_assert!(
                    remaining > 0,
                    "wait-set dec_ref drained source under the call's `src` pin"
                );
            }
            // SAFETY: eq is live (as above).
            let lock = unsafe { &(*eq).lock };
            // SAFETY: paired with the lock_raw above.
            unsafe { lock.unlock_raw(saved) };
            res
        }
    };
    remove_result.map_err(|()| SyscallError::InvalidCapability)?;

    Ok(0)
}

/// `SYS_WAIT_SET_WAIT` (28): block until any registered source becomes ready.
///
/// arg0 = wait set cap index (must have WAIT right).
/// arg1 = `timeout_ms`. `0` blocks indefinitely. [`syscall::WAIT_TRY_ONCE`]
///        (`u64::MAX`) never blocks: with no source ready it returns
///        `WouldBlock`. Any other value bounds the wait, and its expiry
///        returns `WouldBlock` (a badge is any `u64`, so no in-band value can
///        mark it).
///
/// If a source is already ready (from a prior notification), returns immediately.
/// Otherwise blocks until any member fires. The opaque badge chosen at
/// `SYS_WAIT_SET_ADD` time is returned in the secondary return register
/// (rdx on x86-64, a1 on RISC-V). The caller then reads from the identified
/// source normally. A stop of the caller, or the destruction of the wait set
/// while the caller is parked, returns `Interrupted`. Any number of threads
/// may wait on one set; they queue in arrival order, and each readiness
/// notification wakes the longest-waiting one.
#[cfg(not(test))]
pub fn sys_wait_set_wait(tf: UserFrame) -> Result<u64, SyscallError>
{
    let ws_idx = tf.arg(0);
    let timeout_ms = tf.arg(1);

    // SAFETY: syscall entry ensures current_tcb() returns active thread's TCB.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above.
    let cspace_ptr = unsafe { (*tcb).cspace };
    // SAFETY: cspace_ptr validated above.
    let ws_slot = unsafe { lookup_cap(cspace_ptr, ws_idx, WsRights::WAIT) }?;

    // SAFETY: ws_slot validated; object pointer is valid WaitSet.
    let ws_state = unsafe {
        let obj_ptr = ws_slot
            .object
            .ok_or(SyscallError::InvalidCapability)?
            .as_ptr();
        let ws_obj = obj_ptr.cast::<crate::cap::object::WaitSetObject>();
        (*ws_obj).state
    };

    if timeout_ms == syscall::WAIT_TRY_ONCE
    {
        // SAFETY: ws_state is the state of the WaitSet `ws_slot` pins;
        // scheduler lock not held.
        let badge = unsafe { crate::ipc::wait_set::waitset_try_wait(ws_state) }
            .ok_or(SyscallError::WouldBlock)?;
        tf.set_ipc_return(0, badge);
        return Ok(0);
    }

    // Open the park episode before the caller can be queued as a waiter.
    // SAFETY: tcb is the running caller, not yet claimable.
    unsafe { crate::sched::thread::open_park_episode(tcb) };

    let deadline = if timeout_ms == 0
    {
        0
    }
    else
    {
        crate::sched::sleep_deadline_after_ms(timeout_ms)
    };
    // SAFETY: ws_state valid; scheduler lock not held.
    let result = unsafe { crate::ipc::wait_set::waitset_wait(ws_state, tcb, deadline) };

    if let Some(badge) = result
    {
        // A source was already ready; return its badge.
        tf.set_ipc_return(0, badge);
        return Ok(0);
    }

    // Release the wait-set pin before parking (the pin-before-park rule of
    // `PinnedCap`); the wait set's dealloc drain claims this waiter if this
    // was the last reference.
    drop(ws_slot);

    // SAFETY: scheduler initialized; called from syscall context.
    unsafe {
        crate::sched::schedule(crate::sched::Requeue::IfRunnable);
    }

    // A cancellation claim stamped the episode INTERRUPTED, and a timed wait's
    // expiry TIMED_OUT; consume it before the deposit read so a cancelled or
    // expired wait cannot surface a stale badge.
    // SAFETY: tcb still valid after resume.
    let cancel = unsafe { crate::sched::thread::consume_park_cancel(tcb) };
    if cancel != crate::sched::thread::ParkCancel::None
    {
        // SAFETY: tcb validated above.
        unsafe {
            (*tcb).wakeup_value = 0;
        }
        return Err(
            if cancel == crate::sched::thread::ParkCancel::TimedOut
            {
                SyscallError::WouldBlock
            }
            else
            {
                SyscallError::Interrupted
            },
        );
    }

    // On resume, waitset_notify stored the badge in wakeup_value.
    // SAFETY: tcb still valid after resume; wakeup_value set by waitset_notify.
    let badge = unsafe { (*tcb).wakeup_value };
    // SAFETY: tcb validated above; clearing wakeup_value for next wait.
    unsafe {
        (*tcb).wakeup_value = 0;
    }
    tf.set_ipc_return(0, badge);
    Ok(0)
}

#[cfg(test)]
mod tests
{
    use super::{CallFinish, ReplyFinish, finish_call, finish_reply};
    use crate::sched::turn::Returned;

    /// Whether the call's pin holds the endpoint's last reference.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Pin
    {
        Last,
        NotLast,
    }

    /// One step of the model's call finish, in the order it ran.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Step
    {
        Release,
        Link(u32),
        Teardown,
        SwitchTo(u32),
        Schedule,
    }

    /// A call's finish on a model CPU: the pin is or is not the endpoint's last
    /// reference, a link puts the passed thread on the run queue, and a
    /// `schedule()` runs the queue's head. The teardown is the only step that
    /// opens an interrupt window; `window_with_reservation` records one opened
    /// while a reservation was still unsettled.
    struct Model
    {
        pin: Pin,
        steps: Vec<Step>,
        reserved: Option<u32>,
        queue: Vec<u32>,
        ran: Option<u32>,
        window_with_reservation: bool,
    }

    impl Model
    {
        fn new(pin: Pin, reserved: Option<u32>) -> Self
        {
            Self {
                pin,
                steps: Vec::new(),
                reserved,
                queue: Vec::new(),
                ran: None,
                window_with_reservation: false,
            }
        }
    }

    impl CallFinish for Model
    {
        type Passed = u32;
        type LastRef = ();

        unsafe fn release_pin(&mut self) -> Option<()>
        {
            self.steps.push(Step::Release);
            (self.pin == Pin::Last).then_some(())
        }

        unsafe fn link_passed(&mut self, passed: u32)
        {
            self.steps.push(Step::Link(passed));
            assert_eq!(self.reserved.take(), Some(passed));
            self.queue.push(passed);
        }

        unsafe fn teardown(&mut self, (): ())
        {
            self.steps.push(Step::Teardown);
            self.window_with_reservation |= self.reserved.is_some();
        }

        unsafe fn switch_to(&mut self, passed: u32)
        {
            self.steps.push(Step::SwitchTo(passed));
            assert_eq!(self.reserved.take(), Some(passed));
            self.ran = Some(passed);
        }

        unsafe fn schedule(&mut self)
        {
            self.steps.push(Step::Schedule);
            self.ran = self.queue.first().copied();
        }
    }

    fn run(pin: Pin, passed: Option<u32>) -> Model
    {
        let mut m = Model::new(pin, passed);
        // SAFETY: the model's steps have no preconditions.
        unsafe { finish_call(&mut m, passed) };
        m
    }

    // Defect guarded: a call whose pin is the endpoint's last reference while
    // a server is reserved frees the endpoint, whose teardown opens interrupt
    // windows, with the reservation unsettled, so an interrupt handler or a
    // preemption runs while the server is on no queue and current nowhere.
    #[test]
    fn a_last_pin_settles_the_reservation_by_link_before_the_teardown()
    {
        let m = run(Pin::Last, Some(7));
        assert_eq!(
            m.steps,
            [Step::Release, Step::Link(7), Step::Teardown, Step::Schedule]
        );
        assert!(!m.window_with_reservation);
        assert_eq!(m.ran, Some(7), "the passed server still runs");
    }

    #[test]
    fn a_pin_that_is_not_last_switches_to_the_reservation_directly()
    {
        let m = run(Pin::NotLast, Some(7));
        assert_eq!(m.steps, [Step::Release, Step::SwitchTo(7)]);
        assert_eq!(m.ran, Some(7));
    }

    #[test]
    fn a_call_with_no_reservation_releases_then_yields()
    {
        assert_eq!(
            run(Pin::Last, None).steps,
            [Step::Release, Step::Teardown, Step::Schedule]
        );
        assert_eq!(
            run(Pin::NotLast, None).steps,
            [Step::Release, Step::Schedule]
        );
    }

    /// The kind of caller a reply claimed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Kind
    {
        Call,
        Fault,
    }

    /// One step of the model's reply past its claim, in the order it ran.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ReplyStep
    {
        DepositCall,
        DepositFault,
        ReturnTurn,
        WakeFailed,
    }

    /// A reply past its claim on a model: the claimed caller's kind, the
    /// deposit's outcome (`Err` for a staging, pre-allocation or transfer
    /// failure of a call's reply, or a refused redirect of a fault's), and what
    /// the turn's move finds.
    struct ReplyModel
    {
        kind: Kind,
        deposit: Result<(), u32>,
        turn: Returned,
        steps: Vec<ReplyStep>,
    }

    impl ReplyFinish for ReplyModel
    {
        type Error = u32;

        unsafe fn is_fault(&self) -> bool
        {
            self.kind == Kind::Fault
        }

        unsafe fn deposit_fault(&mut self) -> Result<(), u32>
        {
            self.steps.push(ReplyStep::DepositFault);
            self.deposit
        }

        unsafe fn deposit_call(&mut self) -> Result<(), u32>
        {
            self.steps.push(ReplyStep::DepositCall);
            self.deposit
        }

        unsafe fn return_turn(&mut self) -> Returned
        {
            self.steps.push(ReplyStep::ReturnTurn);
            self.turn
        }

        unsafe fn wake_failed(&mut self)
        {
            self.steps.push(ReplyStep::WakeFailed);
        }
    }

    fn reply(
        kind: Kind,
        deposit: Result<(), u32>,
        turn: Returned,
    ) -> (Result<Returned, u32>, Vec<ReplyStep>)
    {
        let mut m = ReplyModel {
            kind,
            deposit,
            turn,
            steps: Vec::new(),
        };
        // SAFETY: the model's steps have no preconditions.
        let result = unsafe { finish_reply(&mut m) };
        (result, m.steps)
    }

    const TURNS: [Returned; 3] = [Returned::NotHeld, Returned::InTime, Returned::RanOut];

    // Defect caught (#1609): a reply whose deposit failed after its claim (a
    // payload, pre-allocation or capability-transfer failure) woke its caller
    // with no move of the turn, so the server kept the caller's lent turn and
    // ran on it while the caller, linked at the tail, started a fresh one: the
    // turn was copied, not moved.
    #[test]
    fn a_failed_reply_moves_the_turn_back_once_before_its_one_wake()
    {
        for (kind, deposit) in [
            (Kind::Call, ReplyStep::DepositCall),
            (Kind::Fault, ReplyStep::DepositFault),
        ]
        {
            for turn in TURNS
            {
                let (result, steps) = reply(kind, Err(7), turn);
                assert_eq!(
                    result,
                    Err(7),
                    "{kind:?}: the server gets the deposit's error"
                );
                assert_eq!(
                    steps,
                    [deposit, ReplyStep::ReturnTurn, ReplyStep::WakeFailed],
                    "{kind:?} {turn:?}"
                );
            }
        }
    }

    // Defect caught: a delivered reply that moves no turn back, or moves it
    // after a wake, or wakes its caller itself, which the syscall then wakes
    // a second time.
    #[test]
    fn a_delivered_reply_moves_the_turn_back_once_and_leaves_the_wake_to_the_syscall()
    {
        for (kind, deposit) in [
            (Kind::Call, ReplyStep::DepositCall),
            (Kind::Fault, ReplyStep::DepositFault),
        ]
        {
            for turn in TURNS
            {
                let (result, steps) = reply(kind, Ok(()), turn);
                assert_eq!(result, Ok(turn), "{kind:?}: the wake is placed by the turn");
                assert_eq!(steps, [deposit, ReplyStep::ReturnTurn], "{kind:?} {turn:?}");
            }
        }
    }
}
