// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/endpoint.rs

//! Endpoint IPC — synchronous call / receive / reply.
//!
//! An endpoint has two intrusive queues:
//! - `send`: callers blocked waiting for a server to `recv`, a FIFO
//!   ([`WaitQueue`]): a receive binds the longest-waiting caller.
//! - `recv`: servers blocked waiting for a caller to `call` ([`RecvQueue`]),
//!   beside the servers published, without the lock, in their CPUs'
//!   parked-receiver slots: a call from a CPU that queues no thread but its
//!   idle thread claims the receiver its own slot holds for this endpoint
//!   without the lock, and any other call takes the longest-waiting queued
//!   receiver, else one in any CPU's slot, those of the caller's NUMA node
//!   first (core/kernel/docs/ipc-internals.md § Wait Queues).
//!
//! ## Protocol
//! The call, receive, and reply paths (`endpoint_call`, `endpoint_recv`,
//! `endpoint_reply`) are specified in core/kernel/docs/ipc-internals.md
//! § Call Path (Sender), § Receive Path (Server), and § Reply Path; the
//! call/reply model is docs/ipc-design.md § The Call/Reply Model.
//!
//! ## Reply capability
//! The reply capability is the implicit, single-use caller binding that
//! docs/ipc-design.md § The Call/Reply Model defines: the server TCB's
//! `reply_tcb` field points at the bound caller's TCB. It occupies no `CSpace`
//! slot.
//!
//! ## Thread safety
//! `endpoint_call` and `endpoint_recv` take `EndpointState::lock` (`ep.lock`)
//! themselves, but for a receive's publish in its CPU's parked-receiver slot
//! and a call's claim of a receiver in its own CPU's slot, which go through
//! the slot's stamp word (`core/kernel/src/ipc/recv_park/mod.rs`); the lock
//! serialises the send/recv queues and the rest of the call/recv rendezvous.
//! `endpoint_reply` takes no lock and serialises through the `reply_tcb` claim.
//! Every other access to a queue or a slot (a canceller's or a dying thread's
//! removal, a drain) holds the owning endpoint's `ep.lock`. Callers enter with no scheduler lock held (lock order:
//! core/kernel/docs/scheduling-internals.md § Lock Hierarchy). A server's `reply_tcb` is
//! claimed by compare-exchange (`endpoint_reply`, cancel, teardown) or by an
//! atomic swap (the `SYS_IPC_REPLY` failure path, the release of an unreplied
//! caller at receive entry, and the receive's rebind, which displaces the
//! earlier binding as it publishes the next); the claim protocol is in
//! core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership, and the swap claim
//! in core/kernel/docs/ipc-internals.md § Park Dispositions and Episodes.

use super::recv_park::{Cut, Refusal};
use super::recv_park::{ParkChoice, RecvQueue, Settle, recv_park_hint_bytes};
use super::source::Source;
use super::source::{LevelWidth, SourceHeader, SourceShape, WaitSetLink, WaitSource};
use crate::cap::cspace::NamedCap;
use crate::cap::freed_ref::FreedRef;
use crate::sched::thread::{IpcThreadState, ThreadControlBlock, ThreadState};

// ── EndpointState ─────────────────────────────────────────────────────────────

/// Kernel state backing an Endpoint capability.
///
/// The send queue is a [`WaitQueue`] and the receive queue a [`RecvQueue`]
/// over one: each O(1) to remove any thread from, which a canceller, a dying
/// thread and a refused park's rollback do; a receiver published in its CPU's
/// parked-receiver slot is removed by a claim of the slot. Callers are bound
/// in arrival order; a call takes the receiver in its own CPU's slot when
/// [`endpoint_call`]'s local claim finds one, and otherwise the longest-waiting
/// queued receiver, else one in any CPU's slot, its NUMA node's first. `lock`
/// serialises every non-atomic field that changes after construction (the
/// bare-field exception of docs/coding-standards.md § Concurrency).
///
/// The state follows the 32-byte `EndpointObject` wrapper in the endpoint's
/// retype slot, and the endpoint's slot hints follow the state ([`hints`],
/// [`retype_bytes`]). `repr(C)` fixes the order asserted below: the fields a
/// call or a receive touches (the header, `send_nonempty`, `receivers`,
/// and the receive queue) take bytes 32 to 63 of the slot, inside its first
/// 64-byte cache line, and the wait-set link, which a call reads only when
/// it queues, ends the state with `recv_round`.
#[repr(C)]
pub struct EndpointState
{
    /// The lock, which serialises the send and receive queues and the
    /// rendezvous (a reply is serialised by the `reply_tcb` claim, not by
    /// it), and in `waiters` the blocked senders, the callers waiting for a
    /// receiver: the send queue.
    pub header: SourceHeader,
    /// `1` iff the send queue is not empty: the endpoint's level, which
    /// `Source::is_ready` reads without the lock, Release-stored under it by
    /// [`EndpointState::refresh_send_ready`] at every change of the queue
    /// (core/kernel/docs/ipc-internals.md § Wait Path).
    pub send_nonempty: crate::sync::atomic::AtomicU32,
    /// Number of capability slots, in every `CSpace`, that name this endpoint
    /// with the Receive right: raised when such a slot is filled and lowered
    /// when it is freed or its dying `CSpace` releases it
    /// (`cap::object::note_slot_filled`, `cap::object::note_slot_released`).
    /// Zero is final: a slot with the Receive right is filled only from
    /// another one (a derive, copy, or move) or at creation, so once none is
    /// left no thread can receive on the endpoint again. A call or receive
    /// reads it under `lock` and fails with `NoReceiver` at zero; the release
    /// that made it zero then drains the queues, or leaves that to the reaper
    /// ([`end_receives`]).
    pub receivers: crate::sync::atomic::AtomicU32,
    /// The blocked receivers (servers waiting for a caller).
    pub recv: RecvQueue,
    /// The endpoint's registration with a wait set.
    pub link: WaitSetLink,
    /// The number of cuts that have ended this endpoint's receives
    /// ([`cut_receives`]), modulo 2^32: each receiver that joins the receive
    /// queue records it, so a queued receiver of an earlier round is one whose
    /// receive has ended, which no call takes and [`wake_ended`] wakes. Guarded
    /// by `lock`.
    pub recv_round: u32,
}

#[expect(
    clippy::non_send_fields_in_send_ty,
    reason = "the fields that are not `Send`, the wait queues and the wait-set back-pointer, \
              are read and written only under the endpoint's `lock`"
)]
// SAFETY: every access to the queues (`header.waiters`, `recv`) and to the
// wait-set link happens under `EndpointState.header.lock`, and
// `send_nonempty` and `receivers` are atomics, so moving the state between
// CPUs exposes no unsynchronised write.
unsafe impl Send for EndpointState {}
// SAFETY: concurrent shared access writes the queues and raw-pointer fields only under
// `EndpointState.header.lock`; the lock-free readiness check
// (`Source::is_ready`) reads only the atomic `send_nonempty`.
unsafe impl Sync for EndpointState {}

/// Bytes of an endpoint's retype slot before its slot hints: the
/// `EndpointObject` wrapper and the state.
const FIXED_BYTES: usize = core::mem::size_of::<crate::cap::object::EndpointObject>()
    + core::mem::size_of::<EndpointState>();

// Pins the layout above: the wrapper is 32 bytes, the fields a call or a
// receive touches end inside the slot's first cache line (a retype slot is
// aligned to at least 128 bytes), and the wrapper and state fit BIN_128, so a
// boot of up to 192 CPUs debits one 128-byte bin per endpoint.
const _: () = {
    use core::mem::{offset_of, size_of};
    assert!(size_of::<crate::cap::object::EndpointObject>() == 32);
    assert!(32 + offset_of!(EndpointState, recv) + size_of::<RecvQueue>() <= 64);
    assert!(offset_of!(EndpointState, link) > offset_of!(EndpointState, recv));
    assert!(FIXED_BYTES <= 128);
};

/// The raw retype debit of one endpoint on a boot of `cpu_count` CPUs: the
/// wrapper, the state, and the slot hints, two bits per CPU
/// ([`recv_park_hint_bytes`]). Rounded to its size class by the retype, it is
/// one 128-byte bin up to 192 CPUs, one 512-byte bin up to 1728, and whole
/// pages above.
pub const fn retype_bytes_for(cpu_count: usize) -> u64
{
    FIXED_BYTES.saturating_add(recv_park_hint_bytes(cpu_count)) as u64
}

// An endpoint's teardown clears its slot in one step (`cap::object::free_source`).
const _: () = assert!(
    retype_bytes_for(crate::sched::MAX_CPUS) <= crate::mm::PAGE_SIZE as u64,
    "an endpoint takes more than a page"
);

/// This boot's raw retype debit of one endpoint, [`retype_bytes_for`] the
/// boot CPU count: what `SYS_CAP_CREATE` debits and its reclaim
/// credits back, and `SYS_SYSTEM_INFO` reports as `EndpointRetypeBytes`.
pub fn retype_bytes() -> u64
{
    retype_bytes_for(boot_cpu_count())
}

/// The boot CPU count, which sizes every endpoint's slot hints.
fn boot_cpu_count() -> usize
{
    crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed) as usize
}

/// The slot hints of endpoint `ep`: the [`recv_park_hint_bytes`] of the boot
/// CPU count that follow its state in its retype slot, atomic bytes that each
/// CPU's parks write its own two bits of and every scan of the parked-receiver
/// slots reads ([`RecvQueue`]).
///
/// # Safety
/// `ep` names a live endpoint that `SYS_CAP_CREATE` created, whose
/// slot is [`retype_bytes`] long, with provenance over the whole slot (the
/// object's `state` pointer), live for the life of the slice.
pub unsafe fn hints<'a>(ep: *mut EndpointState) -> &'a [crate::sync::atomic::AtomicU8]
{
    // SAFETY: the hints start right after the state, inside the slot
    // (contract).
    let first = unsafe { ep.add(1) }.cast::<crate::sync::atomic::AtomicU8>();
    // SAFETY: the slot holds this many bytes after the state, zeroed at
    // creation and from then accessed only as atomics; AtomicU8 has the
    // layout of u8.
    unsafe { core::slice::from_raw_parts(first, recv_park_hint_bytes(boot_cpu_count())) }
}

// SAFETY: EndpointState is repr(C), starts with its header, and the shape's
// offsets are those of its link and of `send_nonempty`, an AtomicU32.
unsafe impl WaitSource for EndpointState
{
    const SHAPE: SourceShape = SourceShape::new(
        core::mem::offset_of!(EndpointState, link),
        core::mem::offset_of!(EndpointState, send_nonempty),
        LevelWidth::U32,
    );
}

impl EndpointState
{
    /// Create a new, empty endpoint with no waiting threads.
    pub fn new() -> Self
    {
        Self {
            header: SourceHeader::new(),
            send_nonempty: crate::sync::atomic::AtomicU32::new(0),
            recv: RecvQueue::new(),
            link: WaitSetLink::new(),
            recv_round: 0,
            receivers: crate::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Count a capability slot just filled with this endpoint and the Receive
    /// right ([`EndpointState::receivers`]).
    pub fn note_receiver_filled(&self)
    {
        self.receivers
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel);
    }

    /// Uncount a slot with the Receive right on this endpoint that is being
    /// freed, or whose dying `CSpace` releases it
    /// ([`EndpointState::receivers`]). Returns whether it was the last.
    pub fn note_receiver_released(&self) -> bool
    {
        // SeqCst: the decrement is a rendezvous access, ordered against a
        // receiver's lock-free publish (recv_park § Ordering). The close of
        // the freed slot's header follows it, and releases it.
        let before = self
            .receivers
            .fetch_sub(1, core::sync::atomic::Ordering::SeqCst);
        debug_assert!(before > 0, "EndpointState receivers underflow");
        before == 1
    }

    /// Whether a capability slot with the Receive right on this endpoint is
    /// left ([`EndpointState::receivers`]). Read under `lock` by a call or a
    /// receive, which then fails at zero; a receive reads its own capability's
    /// slot before it ([`receive_refused`]).
    pub fn has_receiver(&self) -> bool
    {
        self.receivers.load(core::sync::atomic::Ordering::Acquire) != 0
    }

    /// Republish the `send_nonempty` shadow from the current send queue.
    ///
    /// MUST be called under `lock` after every send-queue mutation so the
    /// lockless readers observe the current level: `Source::is_ready`
    /// with Acquire, and a receiver after its lock-free publish with `SeqCst`.
    /// The store is `SeqCst`, the caller's side of that rendezvous
    /// (`core/kernel/src/ipc/recv_park/mod.rs` § Ordering), and its release
    /// pairs with either load.
    ///
    /// # Safety
    /// Caller holds `self.lock` (serialises with all send-queue writers).
    pub unsafe fn refresh_send_ready(&self)
    {
        self.send_nonempty.store(
            u32::from(!self.header.waiters.is_empty()),
            core::sync::atomic::Ordering::SeqCst,
        );
    }
}

// ── Endpoint operations ───────────────────────────────────────────────────────

/// Tear down a rendezvous reply linkage whose park commit was refused
/// (`ParkCommit::RefusedCancel`: a concurrent exit, never a pending
/// upcall, which a call's park waits out; or `ParkCommit::RefusedWake`: a
/// coalesced wake; either refusal cancels the call): CAS the server's
/// `reply_tcb` back to null (the caller's own dealloc may have beaten us; if
/// so it owns the teardown). On the CAS win (the episode claim), stamp the
/// abandoned disposition (`stamp_abandoned_deposit`) so the caller's resume takes
/// the error path, or a fault delivery is made again, clear a timed call's
/// deadline, which its sleep-list add then refuses, and release the
/// wake-in-flight claim so its dealloc can proceed (#160). On a loss, another claimant owns the wake and the deadline,
/// and will clear both. Either way, republish `context_saved` (the park never
/// happened).
///
/// # Safety
/// `server` and `caller` must be valid TCBs: `caller` the running thread,
/// and `server` the receiver its call claimed and pinned, not yet woken.
/// The sleep-list lock is not held.
unsafe fn rollback_uncommitted_call(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
    parked_state: IpcThreadState,
)
{
    // SAFETY: server is a valid TCB per the caller contract.
    let cleared = unsafe {
        (*server)
            .reply_tcb
            .compare_exchange(
                caller,
                core::ptr::null_mut(),
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_ok()
    };
    if cleared
    {
        // SAFETY: caller is a valid TCB per the caller contract, and the CAS
        // win is its episode's exclusive claim.
        unsafe {
            crate::sched::thread::stamp_abandoned_deposit(
                caller,
                crate::sched::thread::ParkKind::of_blocked(parked_state),
            );
        }
        // SAFETY: the CAS just claimed caller's park episode, which has not
        // woken; the sleep-list lock is a leaf, not held (contract).
        unsafe { crate::ipc::cancel_timed_entry(caller) };
        // SAFETY: caller is a valid TCB per the caller contract.
        unsafe {
            (*caller)
                .wake_in_flight
                .store(0, core::sync::atomic::Ordering::Release);
        }
    }
    // SAFETY: caller is a valid TCB per the caller contract.
    unsafe {
        (*caller)
            .context_saved
            .store(1, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Copy the message staged in `src`'s `ipc_msg` into `dst`'s: its header,
/// its `data_count` data words, and its `cap_count` handles, never the whole
/// [`Message`](super::message::Message).
///
/// # Safety
/// `src` and `dst` must be distinct valid TCBs; the caller holds `dst`'s
/// park claim, which owns its `ipc_msg`, and no thread writes `src`'s
/// `ipc_msg` during the copy.
unsafe fn copy_message(src: *const ThreadControlBlock, dst: *mut ThreadControlBlock)
{
    // SAFETY: src is valid and its ipc_msg is not written meanwhile
    // (contract).
    let msg = unsafe { &(*src).ipc_msg };
    // SAFETY: dst is valid, not src, and its ipc_msg is the caller's (contract).
    unsafe { (*dst).ipc_msg.copy_from(msg) };
}

/// This CPU's parked-receiver table when this CPU queues no thread but its
/// idle thread, the occupancy condition of the synchronous wake rule
/// ([`WakeHint::Sync`](crate::sched::WakeHint::Sync)), else `None`: a call
/// from a CPU with other work queued takes the longest-waiting receiver.
///
/// # Safety
/// Interrupts are off, so the CPU stays this one while the table is used.
unsafe fn local_receiver_table() -> Option<&'static super::recv_park::RecvParkTable>
{
    // SAFETY: the per-CPU pointer is installed before any thread runs.
    let scheduler = unsafe { crate::percpu::current_scheduler() };
    // Relaxed, a local read, as the synchronous wake rule reads it: it only
    // chooses a receiver, and every link this CPU made precedes it.
    if scheduler.has_queued_thread()
    {
        return None;
    }
    // SAFETY: as above, and interrupts are off (contract).
    Some(unsafe { crate::percpu::this_cpu_recv_parked() })
}

/// What [`endpoint_call`] did with a call.
pub enum CallRendezvous
{
    /// A receiver was waiting: it is dequeued and bound, and its wake is
    /// claimed by `wake_in_flight`. The caller MUST wake it with
    /// `enqueue_and_wake` after moving any caps, on the CPU
    /// `select_target_cpu` chooses under `hint`.
    Bound
    {
        /// The bound receiver.
        server: *mut ThreadControlBlock,
        /// [`WakeHint::Sync`](crate::sched::WakeHint::Sync) when the caller's
        /// park committed, so its `schedule()` follows before any return to
        /// user mode; [`WakeHint::None`](crate::sched::WakeHint::None) when
        /// the park was refused and the caller runs on.
        hint: crate::sched::WakeHint,
    },
    /// No receiver was waiting: the call is queued on the send queue.
    Queued,
    /// The endpoint has no receiver left ([`EndpointState::receivers`]): the
    /// call is refused, and nothing of the caller changed.
    NoReceiver,
}

/// Bind `server`, a receiver this call has claimed and pinned
/// (`wake_in_flight = 1`), to `caller` for the reply: remove a timed
/// receive's sleep-list entry, publish the reply binding with the caller's
/// turn, and commit the caller's park as `parked_state`, rolling the binding
/// back when the commit is refused. Returns the hint the server's wake takes:
/// [`WakeHint::Sync`](crate::sched::WakeHint::Sync) when the caller's park
/// committed, so its `schedule()` follows before any return to user mode, else
/// [`WakeHint::None`](crate::sched::WakeHint::None). The message is copied
/// after, once any endpoint lock is released ([`copy_message`]).
///
/// The claim made the server the call's alone: it is off every queue and out
/// of every slot, and its pin keeps it allocated until the caller's wake.
/// It may not yet have committed its own park, when a call on another CPU
/// claimed its record between its publish and its commit: the wake then
/// coalesces and refuses that park (`ParkCommit::RefusedWake`).
///
/// # Safety
/// `caller` is the running thread, its message staged in its `ipc_msg`, with
/// interrupts off; `server` is the valid TCB the call claimed and pinned.
unsafe fn bind_server(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
    parked_state: IpcThreadState,
    deadline: u64,
) -> crate::sched::WakeHint
{
    // The claim took the server's receive, so a timed receive's entry goes
    // with it.
    // SAFETY: the claim made server's episode this call's, not yet woken; no
    // sleep-list lock is held.
    unsafe { crate::ipc::cancel_timed_entry(server) };
    debug_assert!(
        // SAFETY: server is the claimed, pinned TCB (contract).
        unsafe { (*server).magic == crate::sched::thread::TCB_MAGIC },
        "endpoint_call: server TCB magic corrupt — use-after-free?"
    );
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to an atomic field of caller, the running thread's valid TCB \
                  by this function's contract"
    )]
    // SAFETY: caller is the running thread's valid TCB (this function's
    // contract), and each field written is an atomic.
    unsafe {
        // Clear context_saved BEFORE the caller becomes wakeable. Every
        // reply-wake claimant reaches the caller through `reply_tcb`
        // (endpoint_reply, dealloc's BlockedOnReply detach and server arm,
        // cancel_ipc_block, the SYS_IPC_REPLY failure-path swap, and the
        // receive-entry release_unreplied_caller swap), Acquire-loading it.
        // Ordering this Relaxed clear before the `reply_tcb` Release makes
        // the Release carry it, so no claimant can observe the stale
        // context_saved==1 left by the caller's previous switch-in and
        // dispatch it onto a stack its switch() has not yet vacated.
        // Mirrors notification_wait's clear-before-register ordering (notification.rs).
        (*caller)
            .context_saved
            .store(0, core::sync::atomic::Ordering::Relaxed);
        // The caller is becoming `parked_state` (BlockedOnReply, or BlockedOnFault
        // for fault delivery): claim it for the eventual reply wake BEFORE publishing
        // reply_tcb. dealloc_object(Thread)'s BlockedOnReply / BlockedOnFault detach
        // Acquire-loads reply_tcb, so this store is visible to it
        // (release/acquire via reply_tcb), and it spins on
        // the flag before retype_free. On reply, enqueue_and_wake clears
        // it; on dealloc cancel, the detach clears it (#160). See
        // core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership.
        (*caller)
            .wake_in_flight
            .store(1, core::sync::atomic::Ordering::Release);
        // A timed call's deadline, too, before reply_tcb is published:
        // the Release carries it to every claimant, which clears it with
        // its claim, and the sleep-list add after the commit below then
        // refuses rather than list a claimed park.
        crate::sched::arm_sleep_deadline(caller, deadline);
    }
    // The receiver serves this call on the caller's turn, taken before the
    // binding publishes, so a claimant that wins the binding finds it.
    // SAFETY: server is claimed by this call; caller is the running thread,
    // with interrupts masked.
    let prior_turn = unsafe { crate::sched::turn::lend_and_take_turn(server, caller) };
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to an atomic field of server, the TCB this call claimed and \
                  pinned"
    )]
    // SAFETY: server is the TCB this call claimed and pinned (contract); each
    // field is an atomic.
    unsafe {
        // The server reached its queue or slot through endpoint_recv, which
        // released any binding it still held, so the slot is empty.
        debug_assert!(
            (*server)
                .reply_tcb
                .load(core::sync::atomic::Ordering::Relaxed)
                .is_null(),
            "endpoint_call: server already holds a reply binding"
        );
        (*server)
            .reply_tcb
            .store(caller, core::sync::atomic::Ordering::Release);
    }
    // SAFETY: caller is the current CPU's running thread (this fn's contract).
    let committed = unsafe {
        crate::sched::commit_blocked_under_local_lock(caller, parked_state, server.cast::<u8>())
    };
    if committed != crate::sched::ParkCommit::Committed
    {
        // The bind did not commit: the turn goes back.
        // SAFETY: as for lend_and_take_turn above.
        unsafe { crate::sched::turn::untake_turn(server, caller, prior_turn) };
        // Refused park (a teardown won, or a stray coalesced wake; a pending
        // upcall refuses neither a call's park nor a fault delivery's);
        // tear down the reply linkage. Every refusal cancels the call.
        // SAFETY: caller and server are valid; server is not yet woken.
        unsafe { rollback_uncommitted_call(server, caller, parked_state) };
        return crate::sched::WakeHint::None;
    }
    if deadline != 0
    {
        // A claimant may already have cleared the deadline (the server
        // replied, or a teardown cancelled the reply park, since the commit);
        // the add then refuses, and the claim owns the episode.
        // SAFETY: caller is the running thread, committed Blocked;
        // a sleep-list lock is a leaf.
        let _ = unsafe { crate::sched::sleep_list_add(caller) };
    }
    crate::sched::WakeHint::Sync
}

/// Pin `server`, a receiver a call just claimed, for its wake: dealloc's
/// removal of a receiver it finds claimed waits on this flag, and only the
/// call's `enqueue_and_wake` clears it.
///
/// # Safety
/// `server` is a valid TCB whose park a call has just claimed.
unsafe fn pin_claimed(server: *mut ThreadControlBlock)
{
    // SAFETY: server is valid (contract); wake_in_flight is an atomic.
    unsafe {
        (*server)
            .wake_in_flight
            .store(1, core::sync::atomic::Ordering::Release);
    }
}

/// Attempt an IPC call on `ep` from `caller`, whose message is staged in its
/// own `ipc_msg`.
///
/// Returns [`CallRendezvous::Bound`] if a receiver was waiting: the message is
/// copied into the receiver's `ipc_msg` ([`copy_message`]), and the calling
/// thread is committed to `parked_state`, unless the park is refused, in
/// which case the reply linkage is rolled back ([`bind_server`]). Returns
/// [`CallRendezvous::Queued`] if no receiver was waiting: the calling thread,
/// its message left in its `ipc_msg` for the receive that binds it, is
/// committed `BlockedOnSend` on the send queue, unless the park is refused,
/// in which case it is unlinked and the call is stamped cancelled.
/// Returns [`CallRendezvous::NoReceiver`], before touching the caller or
/// either queue, when no capability with the Receive right on the endpoint is
/// left.
///
/// A call from a CPU that queues no thread but its idle thread first claims
/// the receiver its parked-receiver table holds for the endpoint, without the
/// endpoint's lock. Any other call takes the lock, then the longest-waiting
/// queued receiver, else a receiver published in any CPU's slot, its own NUMA
/// node's CPUs first ([`claim_slot_receiver`]); with none,
/// it queues as a sender, publishes `send_nonempty`, and scans the slots
/// again, the rendezvous of core/kernel/docs/ipc-internals.md § Wait Queues.
///
/// `parked_state` is the blocked state the caller commits when a receiver was
/// waiting: [`IpcThreadState::BlockedOnReply`] for a normal `SYS_IPC_CALL`, or
/// [`IpcThreadState::BlockedOnFault`] for kernel-synthesized fault delivery
/// (see [`crate::ipc::fault`]). On the send-queue path the caller commits
/// `BlockedOnSend` regardless; the fault discriminator carried on the caller's
/// `in_fault_delivery` flag tells a later [`endpoint_recv`] which awaiting-reply
/// state to transition it to.
///
/// `deadline` is the tick at which a timed call expires, or `0` for an untimed
/// one (a fault delivery is never timed). The one sleep-list entry it arms
/// bounds the whole call, its send park and its reply park
/// (core/kernel/docs/ipc-internals.md § Call Path (Sender)).
///
/// # Safety
/// `ep` must be a live endpoint's `EndpointObject::state` pointer, whose
/// provenance covers the slot hints after the state ([`hints`]). `caller`
/// must be valid and the running thread, its message staged in its `ipc_msg`. Call with no scheduler lock and no
/// `ep.lock` held.
pub unsafe fn endpoint_call(
    ep: *mut EndpointState,
    caller: *mut ThreadControlBlock,
    parked_state: IpcThreadState,
    deadline: u64,
) -> CallRendezvous
{
    // The raw pointer, whose provenance covers the slot hints after the state.
    let ep_slot = ep;
    // SAFETY: ep validated by caller.
    let ep = unsafe { &mut *ep };
    // SAFETY: ep_slot names the live endpoint (contract).
    let hints = unsafe { hints(ep_slot) };

    // The local claim, without ep.lock: a receiver parked on this CPU,
    // claimed in its slot. Interrupts stay off from the claim to the bind's
    // end, so the CPU stays this one.
    // SAFETY: the kernel runs at ring 0 / S-mode; restored below.
    let irq = unsafe { crate::arch::current::cpu::save_and_disable_interrupts() };
    if ep.has_receiver()
        // SAFETY: interrupts are off.
        && let Some(table) = unsafe { local_receiver_table() }
    {
        // SAFETY: table is this CPU's, and interrupts are off.
        let server = unsafe { table.take_local(&raw const ep.recv, hints) };
        if !server.is_null()
        {
            // SAFETY: caller is the running thread, interrupts are off, and
            // server is claimed and pinned.
            let hint = unsafe { bind_server(server, caller, parked_state, deadline) };
            // SAFETY: the flags saved above, on this CPU.
            unsafe { crate::arch::current::cpu::restore_interrupts(irq) };
            // SAFETY: caller is the running thread, whose staged ipc_msg only
            // the server's reply writes, and the server cannot run before the
            // caller's wake; server is the TCB the claim pinned, not the
            // caller (a running thread is in no slot).
            unsafe { copy_message(caller, server) };
            return CallRendezvous::Bound { server, hint };
        }
    }
    // SAFETY: the flags saved above, on this CPU.
    unsafe { crate::arch::current::cpu::restore_interrupts(irq) };

    // SAFETY: lock serialises the send/recv queues and the call/recv rendezvous
    // (reply is serialised by the `reply_tcb` claim); paired with unlock_raw below.
    let saved = unsafe { ep.header.lock.lock_raw() };

    // Read under ep.lock: the release that took the count to zero takes this
    // lock after its decrement to drain the queues, so a call either sees zero
    // here or queues before that drain, which releases it.
    if !ep.has_receiver()
    {
        // SAFETY: paired with lock_raw above.
        unsafe { ep.header.lock.unlock_raw(saved) };
        return CallRendezvous::NoReceiver;
    }
    // Is a server waiting? The longest-waiting queued receiver, else one
    // published in any CPU's slot, this CPU's node's first
    // (core/kernel/docs/ipc-internals.md § Wait Queues).
    // SAFETY: ep.lock is held.
    let mut server = unsafe { ep.recv.pop(&ep.recv_round) };
    if server.is_null()
    {
        // SAFETY: ep.lock is held, with interrupts off, and hints are the
        // endpoint's.
        server = unsafe { claim_slot_receiver(&ep.recv, hints) };
    }
    else
    {
        debug_assert!(
            // SAFETY: a queued receiver is a live TCB, its park committed
            // under ep.lock or before its eviction.
            unsafe { (*server).state == ThreadState::Blocked },
            "endpoint_call: queued server not Blocked"
        );
    }
    let queued = server.is_null();
    if queued
    {
        // No server available: queue as a sender. A fair caller's turn goes
        // with its call (sched::turn), for the receive that binds it to take.
        // SAFETY: caller is the running thread, published only by the push
        // below; ep.lock is held with interrupts masked.
        unsafe { crate::sched::turn::lend_turn_out(caller) };
        // Clear context_saved before enqueuing on the send queue.
        // See notification.rs notification_wait for the full rationale.
        // SAFETY: caller validated by syscall layer; context_saved is AtomicU32.
        unsafe {
            (*caller)
                .context_saved
                .store(0, core::sync::atomic::Ordering::Relaxed);
        }
        // The message stays in caller.ipc_msg, which the queue's ep.lock owns from
        // the push below, for the receive that binds it.
        // SAFETY: caller is the running thread, on no wait queue; ep.lock held.
        unsafe { ep.header.waiters.push(caller) };
        // Publish the queued caller (SeqCst), then scan the slots again: a
        // receiver that published before reading send_nonempty and missed
        // this store is in its slot now.
        // SAFETY: ep.lock held.
        unsafe { ep.refresh_send_ready() };
        // SAFETY: ep.lock is held, with interrupts off, and hints are the
        // endpoint's.
        server = unsafe { claim_slot_receiver(&ep.recv, hints) };
        if !server.is_null()
        {
            // SAFETY: ep.lock held; caller was pushed above.
            let _ = unsafe { ep.header.waiters.remove(caller) };
            // SAFETY: ep.lock held.
            unsafe { ep.refresh_send_ready() };
        }
    }
    if !server.is_null()
    {
        // SAFETY: the pop or the slot claim under ep.lock just claimed server.
        unsafe { pin_claimed(server) };
        // SAFETY: caller is the running thread, with interrupts off under
        // ep.lock; server is claimed and pinned.
        let hint = unsafe { bind_server(server, caller, parked_state, deadline) };
        // SAFETY: paired with lock_raw above.
        unsafe { ep.header.lock.unlock_raw(saved) };
        // The message goes to the server after the lock: the claim and the
        // pin, which only the caller's enqueue_and_wake clears, own its
        // ipc_msg until that wake.
        // SAFETY: caller is the running thread, whose staged ipc_msg only the
        // server's reply writes, and the server cannot run before the wake;
        // server is the TCB the claim pinned, not the caller (a running
        // thread is on no receive queue and in no slot).
        unsafe { copy_message(caller, server) };
        return CallRendezvous::Bound { server, hint };
    }

    let blocked_on = core::ptr::from_mut::<EndpointState>(ep).cast::<u8>();
    // SAFETY: caller is the current CPU's running thread (this fn's contract);
    // held ep.lock excludes send-queue writes.
    let committed = unsafe {
        crate::sched::commit_blocked_under_local_lock(
            caller,
            IpcThreadState::BlockedOnSend,
            blocked_on,
        )
    };
    if committed != crate::sched::ParkCommit::Committed
    {
        // Refused park (a teardown won, or a stray coalesced wake — each cancels
        // the call; a pending upcall refuses neither a call's park nor a fault
        // delivery's); unlink from the send queue.
        // SAFETY: ep.lock held; caller is a valid TCB.
        unsafe {
            let _ = ep.header.waiters.remove(caller);
        }
        // SAFETY: ep.lock held.
        unsafe { ep.refresh_send_ready() };
        // ep.lock has been held continuously since the enqueue above, so
        // this teardown is the episode's sole owner: stamp so the
        // caller resumes via the disposition, unless it is exiting.
        // SAFETY: caller is the running thread, which owns its own
        // in_fault_delivery, and this teardown holds its park claim.
        let kind = unsafe { crate::sched::thread::ParkKind::of_sender(caller) };
        // SAFETY: as above, this teardown is the episode's exclusive claimant
        // (a failed park commit's binding teardown under the held ep.lock).
        unsafe { crate::sched::thread::stamp_abandoned_deposit(caller, kind) };
        // SAFETY: caller is a valid TCB; context_saved is an atomic.
        unsafe {
            (*caller)
                .context_saved
                .store(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    else if deadline != 0
    {
        // SAFETY: caller is the running thread, committed Blocked and queued
        // under the ep.lock held since its push.
        unsafe { crate::ipc::arm_timed_park(caller, deadline, "endpoint_call") };
    }
    // Notify a registered wait set of every call queued, not only the one
    // that made the send queue non-empty: each arrival wakes one of the
    // threads waiting on the set (core/kernel/docs/ipc-internals.md
    // § Readiness Notification).
    if committed == crate::sched::ParkCommit::Committed
        && let Some((set, member)) = ep.link.get()
    {
        // SAFETY: a link read under the held ep.lock names a live set.
        unsafe { crate::ipc::wait_set::waitset_notify(set, member) };
    }
    // SAFETY: paired with lock_raw above.
    unsafe { ep.header.lock.unlock_raw(saved) };
    CallRendezvous::Queued
}

/// Release the caller still bound to `server` by an earlier receive that was
/// never replied to.
///
/// The swap of `reply_tcb` to null is the episode claim, competing as any
/// reply-slot claim does with `cancel_ipc_block`, a timed call's expiry, and
/// the `dealloc_object(Thread)` client and server arms. The other claimants
/// cannot run meanwhile: `endpoint_reply`, the `SYS_IPC_REPLY` failure-path
/// swap and the receive's rebind run on this thread, and `endpoint_call`'s
/// rollback only while this server is parked. On a win the caller is
/// released as [`release_displaced_caller`] describes.
///
/// # Safety
/// `server` must be the running thread's valid TCB. Call with no scheduler
/// or endpoint lock held.
unsafe fn release_unreplied_caller(server: *mut ThreadControlBlock)
{
    // SAFETY: server valid per contract; reply_tcb is AtomicPtr.
    let caller = unsafe {
        (*server)
            .reply_tcb
            .swap(core::ptr::null_mut(), core::sync::atomic::Ordering::AcqRel)
    };
    if !caller.is_null()
    {
        // The unanswered caller gets its turn back.
        // SAFETY: server is the running thread; the swap claimed caller.
        unsafe { crate::sched::turn::reclaim_turn(server, caller) };
    }
    // SAFETY: a non-null caller is the binding the swap claimed; no lock held.
    unsafe { release_displaced_caller(caller) };
}

/// Release `caller`, a reply binding whose episode a swap of the server's
/// `reply_tcb` just claimed (at receive entry, or by the rebind of the next
/// caller); a null `caller` is no binding. The caller's call fails with
/// `Interrupted`, a fault-blocked caller is killed (one blocked on its
/// restartable syscall's user copy has that syscall fail with
/// `InvalidAddress`), or a caller blocked in an upcall delivery has the upcall
/// dropped and resumes; a timed call's sleep-list entry is removed; and the
/// caller is woken. The `wake_in_flight` pin set at bind keeps it alive until
/// that wake clears it.
///
/// # Safety
/// `caller` is null, or the valid TCB of a binding the caller's swap claimed.
/// Call with no scheduler or endpoint lock held.
unsafe fn release_displaced_caller(caller: *mut ThreadControlBlock)
{
    if caller.is_null()
    {
        return;
    }
    // SAFETY: the swap won the caller's episode, so this thread holds its park
    // claim, and its wake_in_flight pin keeps the TCB allocated until
    // enqueue_and_wake clears it.
    let kind = unsafe { crate::sched::thread::ParkKind::of_sender(caller) };
    // SAFETY: the swap is the episode's exclusive claim; the pin keeps caller
    // allocated.
    unsafe { crate::sched::thread::stamp_cancelled_deposit(caller, kind) };
    // SAFETY: the swap just claimed caller's park episode, which has not
    // woken; no sleep-list lock is held (contract).
    unsafe { crate::ipc::cancel_timed_entry(caller) };
    // SAFETY: the wake_in_flight pin keeps caller a valid TCB.
    let target_cpu = unsafe { crate::sched::select_target_cpu(caller) };
    // SAFETY: caller is valid (pinned), target_cpu came from
    // select_target_cpu, and no scheduler lock is held (contract).
    unsafe { crate::sched::enqueue_and_wake(caller, target_cpu) };
}

/// What a receive keeps of a sender it bound for its reply
/// (`bind_next_sender`): `cspace`, its `CSpace` identity, copied under
/// `ep.lock` as its message is copied into the receiver's `ipc_msg`. It
/// carries no pointer to the sender: once the receive drops the lock, a
/// canceller can claim the reply binding and wake the sender, which can exit
/// and be freed. The capability transfer resolves the source `CSpace` from
/// `cspace`.
pub struct BoundSender
{
    pub cspace: crate::cap::CSpaceIdentity,
}

/// Dequeue the first live sender on `ep` and bind it to `server` for the
/// reply, under `ep.lock`, which the caller holds, copying its message into
/// `server`'s `ipc_msg`.
///
/// Returns `Some((bound, displaced))` when a sender was bound: `displaced` is
/// the binding the rebind's swap displaced (null when the slot was empty),
/// which the caller MUST release with [`release_displaced_caller`] once it has
/// dropped `ep.lock`. Returns `None` when the send queue holds no live sender,
/// and `server`'s binding is then unchanged and its `ipc_msg` holds no word of
/// a skipped sender's message.
///
/// # Safety
/// `server` must be the running thread's valid TCB, and `ep.lock` held.
unsafe fn bind_next_sender(
    ep: &mut EndpointState,
    server: *mut ThreadControlBlock,
) -> Option<(BoundSender, *mut ThreadControlBlock)>
{
    // Dequeue successive senders, skipping any that exited
    // mid-rebind. The BlockedOnSend → BlockedOnReply transition publishes the
    // reply binding (`server.reply_tcb`, the caller's `ipc_state` /
    // `blocked_on_object`), and `dealloc_object(Thread)` uses the caller's
    // `(ipc_state, blocked_on_object)` to find and clear that binding when the
    // caller dies. `endpoint_call` keeps the two consistent by committing the
    // transition under the scheduler lock (`commit_blocked_under_local_lock`);
    // this path does the same via `commit_reply_rebind_under_local_lock`, which
    // publishes `reply_tcb` inside that hold. If the caller exited
    // concurrently the commit refuses and publishes nothing, so no stale
    // `reply_tcb` survives to fire against the freed/reused slot (#289
    // use-after-free / double-enqueue; #284 TCB-field corruption); this path
    // then retires the dequeued sender's episode and skips to the next.
    loop
    {
        // SAFETY: ep.lock is held.
        let caller = unsafe { ep.header.waiters.pop() };
        // Republish the send-queue level after each dequeue (the queue may now be
        // empty) for the lockless wait-set level self-heal (#285).
        // SAFETY: ep.lock held.
        unsafe { ep.refresh_send_ready() };
        if caller.is_null()
        {
            return None;
        }
        // The message is copied now, before the commit publishes the binding,
        // as the CSpace identity below is.
        // SAFETY: caller was dequeued under the held ep.lock, which owns its
        // queued ipc_msg; server is the running thread, which owns its own and
        // is on no send queue, so it is not caller.
        unsafe { copy_message(caller, server) };
        // The sender's CSpace identity is copied now, before the commit
        // publishes the binding: from that publication a canceller (a
        // timed call's expiry, a teardown) can claim the binding and wake
        // the caller, which can then exit and be freed while the receive's
        // capability transfer is still to run.
        // SAFETY: caller dequeued from the send queue under ep.lock, which the
        // dealloc of a BlockedOnSend thread takes to unlink it, so it is
        // live.
        let cspace = unsafe { crate::cap::CSpaceIdentity::of_thread(caller) };
        // A fault sender (kernel-synthesized delivery) parks as BlockedOnFault
        // so its reply and its cancellation take the fault outcomes
        // (docs/fault-handling.md § Delivery, Resume, and Kill, § Kernel
        // Copies, § Asynchronous Upcalls); a normal call sender parks as
        // BlockedOnReply.
        // SAFETY: caller dequeued from the send queue; in_fault_delivery always valid.
        let parked = if unsafe { (*caller).in_fault_delivery }
        {
            IpcThreadState::BlockedOnFault
        }
        else
        {
            IpcThreadState::BlockedOnReply
        };
        // Caller transitions BlockedOnSend → `parked` (BlockedOnReply, or
        // BlockedOnFault for a fault sender): claim it for the eventual reply
        // wake BEFORE the rebind publishes reply_tcb, so dealloc's
        // BlockedOnReply / BlockedOnFault detach (which Acquire-loads
        // reply_tcb) sees the flag and gates on it before retype_free (#160).
        // SAFETY: caller dequeued from the send queue under ep.lock.
        unsafe {
            (*caller)
                .wake_in_flight
                .store(1, core::sync::atomic::Ordering::Release);
        }
        // Commit the rebind under the caller's scheduler lock so the
        // (ipc_state, blocked_on_object) publication is serialised with
        // dealloc_object(Thread)'s Exited mark.
        // A timed call keeps its sleep-list entry: the timeout bounds the
        // reply park too.
        // SAFETY: caller is a valid Blocked TCB dequeued from the send queue;
        // server is the running thread.
        let committed =
            unsafe { crate::sched::commit_reply_rebind_under_local_lock(caller, parked, server) };
        if let Some(displaced) = committed
        {
            return Some((BoundSender { cspace }, displaced));
        }
        // Refused: the caller is dying, and nothing was published. The
        // send-queue dequeue above is the episode claim (and why a concurrent
        // cancel_ipc_block's unlink lost and did not stamp), so stamp it as
        // every claimant does, before releasing the wake-in-flight gate:
        // after the release the dying caller's dealloc may free the TCB. The
        // refusal already removed a timed call's entry. Then skip this dead
        // sender.
        // SAFETY: caller validated; ep.lock held, and the send-queue dequeue
        // is the episode's exclusive claim.
        unsafe {
            crate::sched::thread::stamp_abandoned_deposit(
                caller,
                crate::sched::thread::ParkKind::of_blocked(parked),
            );
        }
        // SAFETY: caller is a valid TCB dequeued under ep.lock;
        // wake_in_flight is an atomic.
        unsafe {
            (*caller)
                .wake_in_flight
                .store(0, core::sync::atomic::Ordering::Release);
        }
        // The skipped sender's message leaves the receiver, whose resume
        // could otherwise publish it on a fail-open path.
        // SAFETY: server is the running thread, which owns its ipc_msg.
        unsafe { (*server).ipc_msg.begin(0, 0) };
    }
}

/// Why a receive bound no sender.
pub enum RecvMiss
{
    /// No sender was waiting. From [`endpoint_recv`], the server's park
    /// committed: it blocks at its `schedule()`.
    NoSender,
    /// No sender was waiting and [`endpoint_recv`]'s park was refused: the
    /// server is off the recv queue and runs on past its `schedule()`.
    ParkRefused,
    /// The endpoint has no receiver left ([`EndpointState::receivers`]): the
    /// receive's own capability was freed after its lookup. Nothing of the
    /// server changed under `ep.lock`.
    NoReceiver,
    /// The endpoint has another receiver, but the receive's own capability has
    /// left its slot since its lookup, or a call that carries it is ending its
    /// receives or has ended them ([`NamedCap::receivable`]), in which case the
    /// capability may still be in its slot. Nothing of the server changed under
    /// `ep.lock`.
    Interrupted,
}

/// Attempt to receive on `ep` as `server`.
///
/// First releases a caller still bound from an earlier unreplied receive
/// (`release_unreplied_caller`). Returns `Ok(bound)` if a sender was waiting
/// (server continues running with the sender's message in its `ipc_msg`;
/// sender remains blocked on reply, and [`BoundSender`] holds what the
/// receive keeps of it).
/// Returns [`RecvMiss::NoSender`] if no sender was available and the server is
/// committed `BlockedOnRecv`, published in its CPU's parked-receiver slot or
/// on the receive queue, and [`RecvMiss::ParkRefused`] if none was and the
/// park was refused, in which case the server is withdrawn and, on a teardown
/// or upcall refusal that won its withdrawal, its park is stamped INTERRUPTED;
/// a refusal that lost the withdrawal leaves the claimant's deposit standing,
/// and one for an upcall commits the park again for the claimant's wake
/// ([`RecvMiss::NoSender`]).
/// Returns, without parking or binding a sender, [`RecvMiss::NoReceiver`] when
/// no capability with the Receive right on the endpoint is left, and
/// [`RecvMiss::Interrupted`] when another is but `cap`, the one this receive
/// came through, has left its slot, or a call that carries it is ending its
/// receives or has ended them ([`NamedCap::receivable`]): the drain that ends
/// the endpoint's receives ([`cut_freed`], [`interrupt_receives`]) may have
/// passed already.
///
/// A receive that finds no caller queued publishes the server in its CPU's
/// slot for the endpoint without the endpoint's lock, then reads
/// `send_nonempty`, the receive rights and `cap` again (`SeqCst`) and withdraws
/// to the locked path if any changed (core/kernel/docs/ipc-internals.md § Wait
/// Queues). A receive that finds a caller queued, or its CPU's slot for the
/// endpoint already holding a receiver, takes `ep.lock` and binds the
/// longest-waiting caller or joins the receive queue.
///
/// `deadline` is the tick at which a timed receive's park expires, or `0` for
/// an untimed one.
///
/// # Safety
/// `ep` must be a live endpoint's `EndpointObject::state` pointer, whose
/// provenance covers the slot hints after the state ([`hints`]), and the
/// caller holds a reference to it. `cap` is the capability with the Receive
/// right on it that the caller resolved. `server` must be valid and the
/// running thread. Call with no scheduler lock and no `ep.lock` held.
#[expect(
    clippy::inline_always,
    reason = "the receive of SYS_IPC_RECV and SYS_IPC_REPLY_RECV is the one caller; out of \
              line, every round trip pays a frame and the callee-saved spills of this body"
)]
#[inline(always)]
pub unsafe fn endpoint_recv(
    ep: *mut EndpointState,
    cap: NamedCap<'_>,
    server: *mut ThreadControlBlock,
    deadline: u64,
) -> Result<BoundSender, RecvMiss>
{
    // SAFETY: server is the running thread; no lock held (contract).
    unsafe { release_unreplied_caller(server) };
    // SAFETY: server is the running thread, in a syscall, whose interrupts are
    // masked, and is published as a receiver only below.
    unsafe { crate::sched::turn::keep_own_turn(server) };

    // The raw pointer, whose provenance covers the slot hints after the state.
    let ep_slot = ep;
    // SAFETY: ep validated by caller.
    let ep = unsafe { &mut *ep };
    // SAFETY: ep_slot names the live endpoint (contract).
    let hints = unsafe { hints(ep_slot) };

    if ep.has_receiver() && ep.send_nonempty.load(core::sync::atomic::Ordering::Acquire) == 0
    {
        // SAFETY: the kernel runs at ring 0 / S-mode; restored below.
        let irq = unsafe { crate::arch::current::cpu::save_and_disable_interrupts() };
        // SAFETY: ep_slot names the live endpoint, which the caller's
        // reference keeps; server is the running thread; interrupts are off.
        let parked = unsafe { park_in_slot(ep_slot, hints, cap, server, deadline) };
        // SAFETY: the flags saved above, on this CPU.
        unsafe { crate::arch::current::cpu::restore_interrupts(irq) };
        if let Some(parked) = parked
        {
            return Err(parked);
        }
    }

    // SAFETY: lock serialises the send/recv queues and the call/recv rendezvous
    // (reply is serialised by the `reply_tcb` claim); paired with unlock_raw below.
    let saved = unsafe { ep.header.lock.lock_raw() };

    // Read under ep.lock, as `endpoint_call` reads it: a receiver parked after
    // the drain that followed the count's last decrement would never be woken.
    // So with the receive's own capability: a hold after the first of the
    // drain that followed its free reads the free.
    if let Some(gone) = receive_refused(ep, cap)
    {
        // SAFETY: paired with lock_raw above.
        unsafe { ep.header.lock.unlock_raw(saved) };
        return Err(gone);
    }

    // SAFETY: server is the running thread; ep.lock held.
    if let Some((bound, displaced)) = unsafe { bind_next_sender(ep, server) }
    {
        // Entry released any earlier binding, and only this thread binds.
        debug_assert!(
            displaced.is_null(),
            "endpoint_recv: server already held a reply binding"
        );
        // SAFETY: paired with lock_raw above.
        unsafe { ep.header.lock.unlock_raw(saved) };
        return Ok(bound);
    }

    // No sender — block server on recv queue.
    // Clear context_saved before enqueuing on the recv queue.
    // See notification.rs notification_wait for the full rationale.
    // SAFETY: server validated by syscall layer; context_saved is AtomicU32.
    unsafe {
        (*server)
            .context_saved
            .store(0, core::sync::atomic::Ordering::Relaxed);
    }
    // SAFETY: server is the running thread, on no wait queue and in no live
    // slot; ep.lock is held.
    unsafe { ep.recv.push(server, ep.recv_round) };
    let blocked_on = core::ptr::from_mut::<EndpointState>(ep).cast::<u8>();
    // SAFETY: server is the current CPU's running thread (this fn's contract);
    // held ep.lock excludes recv-queue writes.
    let committed = unsafe {
        crate::sched::commit_blocked_under_local_lock(
            server,
            IpcThreadState::BlockedOnRecv,
            blocked_on,
        )
    };
    let parked = committed == crate::sched::ParkCommit::Committed;
    if !parked
    {
        // Refused park; unlink from the recv queue. ep.lock has been held
        // across enqueue/commit/rollback, so the rollback owns the episode.
        // A teardown or upcall refusal stamps INTERRUPTED so the server's
        // resume reports the cancellation instead of publishing a stale
        // ipc_msg; a coalesced-wake refusal leaves the deposit standing.
        // SAFETY: ep.lock held; server is a valid TCB, its slot pointer null.
        unsafe {
            let _ = ep.recv.remove(server);
        }
        if committed == crate::sched::ParkCommit::RefusedCancel
        {
            // SAFETY: the rollback under the continuously held ep.lock is
            // the episode's exclusive claimant.
            unsafe {
                crate::sched::thread::stamp_park_deposit(
                    server,
                    crate::sched::thread::PARK_DISPOSITION_INTERRUPTED,
                );
            }
        }
        // SAFETY: server is a valid TCB; context_saved is an atomic.
        unsafe {
            (*server)
                .context_saved
                .store(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    else if deadline != 0
    {
        // SAFETY: server is the running thread, committed Blocked and queued
        // under the ep.lock held since its push.
        unsafe { crate::ipc::arm_timed_park(server, deadline, "endpoint_recv") };
    }
    // SAFETY: paired with lock_raw above.
    unsafe { ep.header.lock.unlock_raw(saved) };
    Err(
        if parked
        {
            RecvMiss::NoSender
        }
        else
        {
            RecvMiss::ParkRefused
        },
    )
}

/// The lock-free park of [`endpoint_recv`]: publish `server` in this CPU's
/// slot for the endpoint, evicting the slot's older receiver of another
/// endpoint to that endpoint's receive queue when the table is full, read
/// `send_nonempty`, the receive rights and the receive's own capability `cap`
/// again, and commit the park. Returns the receive's outcome, or `None` when
/// the receive takes the locked path: this CPU's slot for the endpoint holds a
/// receiver already, or the reads after the publish found a caller queued, no
/// receive right left, or `cap` gone from its slot or its receives ended by a
/// call that carries it ([`NamedCap::receivable`]).
///
/// The server's record is tentative until those reads pass, so no call takes a
/// receive that its capability no longer covers; then it is claimable, by a
/// call on another CPU or a drain, before its park commits: such a claim
/// deposits and wakes, the wake coalesces, and the commit refuses
/// (`ParkCommit::RefusedWake`), so the resume reads the deposit. A commit
/// refused for a teardown or an upcall withdraws the record; when a claimant
/// won it first, the server commits again with the upcall ignored
/// ([`crate::sched::commit_blocked_claimed`]), so that it resumes only at the
/// claimant's wake, after the deposit. A timed receive's deadline is stored
/// before the publish, so a claim clears it and the sleep-list add after the
/// commit refuses.
///
/// # Safety
/// `ep` is a live endpoint's state pointer with provenance over its retype
/// slot, kept live by the caller's reference; `hints` are its slot hints;
/// `server` is the running thread; interrupts are off.
unsafe fn park_in_slot(
    ep: *mut EndpointState,
    hints: &[crate::sync::atomic::AtomicU8],
    cap: NamedCap<'_>,
    server: *mut ThreadControlBlock,
    deadline: u64,
) -> Option<RecvMiss>
{
    use core::sync::atomic::Ordering::{Relaxed, SeqCst};

    // SAFETY: interrupts are off, so the CPU stays this one.
    let table = unsafe { crate::percpu::this_cpu_recv_parked() };
    // SAFETY: ep is live (contract).
    let queue = unsafe { &raw const (*ep).recv };
    let index = match table.choose(queue, hints)
    {
        ParkChoice::Queue => return None,
        ParkChoice::Slot { index } => index,
        ParkChoice::Evict { index, stamp } =>
        {
            if let Some((evicted_queue, evicted)) = table.evict(index, stamp)
            {
                // SAFETY: the record named evicted_queue's endpoint, whose
                // dealloc waits for this transit's end before it frees it;
                // this CPU holds no lock, and interrupts are off.
                unsafe { link_evicted(evicted_queue, table, index, stamp, evicted) };
            }
            index
        }
    };
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "a store to an atomic field of server, the running thread's valid TCB, and the \
                  arm of its deadline"
    )]
    // SAFETY: server is the running thread (contract), not yet claimable;
    // context_saved is atomic.
    unsafe {
        // Clear context_saved before the server becomes claimable.
        // See notification.rs notification_wait for the full rationale.
        (*server).context_saved.store(0, Relaxed);
        // A timed receive's deadline, before the publish carries it to every
        // claimant, which clears it with its claim.
        crate::sched::arm_sleep_deadline(server, deadline);
    }
    let key = park_key(ep);
    // SAFETY: interrupts are off and server is this CPU's running thread; the
    // slot is empty or in this CPU's transit.
    let stamp = unsafe { table.publish(index, key, hints, server) };
    // The reads after the publish (SeqCst; the rendezvous of
    // core/kernel/docs/ipc-internals.md § Wait Queues).
    // SAFETY: ep is live (contract); both fields are atomics.
    let caller_queued = unsafe { (*ep).send_nonempty.load(SeqCst) } != 0;
    // SAFETY: as above.
    let unreceivable = unsafe { (*ep).receivers.load(SeqCst) } == 0;
    let settled = Settle::of(|| !caller_queued && !unreceivable && cap.receivable());
    table.settle(index, stamp, settled);
    if settled == Settle::Retracted
    {
        // SAFETY: server is the running thread; both fields are atomics.
        unsafe { undo_slot_park(server) };
        return None;
    }
    // SAFETY: server is the current CPU's running thread (contract).
    let committed = unsafe {
        crate::sched::commit_blocked_under_local_lock(
            server,
            IpcThreadState::BlockedOnRecv,
            ep.cast::<u8>(),
        )
    };
    if committed == crate::sched::ParkCommit::Committed
    {
        if deadline != 0
        {
            // A claimant may already have cleared the deadline; the add then
            // refuses, and the claim owns the episode.
            // SAFETY: server is the running thread, committed Blocked;
            // a sleep-list lock is a leaf.
            let _ = unsafe { crate::sched::sleep_list_add(server) };
        }
        return Some(RecvMiss::NoSender);
    }
    // Refused. A won withdrawal makes the refusal the episode's owner: a
    // cancelled or upcall refusal stamps INTERRUPTED; a coalesced-wake refusal
    // leaves the deposit standing.
    if table.withdraw(index, stamp)
    {
        // SAFETY: server is the running thread; both fields are atomics.
        unsafe { undo_slot_park(server) };
        if committed == crate::sched::ParkCommit::RefusedCancel
        {
            // SAFETY: the won withdrawal is the episode's exclusive claim.
            unsafe {
                crate::sched::thread::stamp_park_deposit(
                    server,
                    crate::sched::thread::PARK_DISPOSITION_INTERRUPTED,
                );
            }
        }
        return Some(RecvMiss::ParkRefused);
    }
    // A lost withdrawal: a claimant owns the episode. A coalesced-wake refusal
    // follows its deposit; a teardown or an upcall refusal may come before it, so
    // the server parks for the claimant's wake.
    // SAFETY: as for the commit above; ep is live (contract).
    Some(unsafe { settle_lost_withdrawal(ep, server, committed) })
}

/// The end of a [`park_in_slot`] whose commit was refused (`committed`) and
/// whose withdrawal lost: a claimant owns `server`'s episode and resumes it
/// with its wake, after its deposit. A refusal for a teardown or an upcall came
/// before that wake, so the server commits again with the upcall ignored and,
/// once committed, waits for the wake. A teardown that won leaves the server to
/// its `schedule()`'s drain, which waits out the claimant's pin: the claimant
/// set it under the endpoint's lock in the hold that won the record, so one
/// pass through that lock orders the pin before the drain reads it. A claim
/// that took no lock is a local call's, which runs on this CPU and so
/// finished before the server resumed.
///
/// # Safety
/// `ep` is live, kept so by the caller's reference; `server` is the running
/// thread; interrupts are off and no lock is held.
unsafe fn settle_lost_withdrawal(
    ep: *mut EndpointState,
    server: *mut ThreadControlBlock,
    committed: crate::sched::ParkCommit,
) -> RecvMiss
{
    use crate::sched::ParkCommit;

    let committed = if committed == ParkCommit::RefusedCancel
    {
        // SAFETY: server is the current CPU's running thread (contract).
        unsafe {
            crate::sched::commit_blocked_claimed(
                server,
                IpcThreadState::BlockedOnRecv,
                ep.cast::<u8>(),
            )
        }
    }
    else
    {
        committed
    };
    if committed == ParkCommit::Committed
    {
        // The claim cleared any deadline, so no sleep-list add is owed.
        return RecvMiss::NoSender;
    }
    if committed == ParkCommit::RefusedCancel
    {
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "one pass through the live endpoint's lock: its lock and its unlock"
        )]
        // SAFETY: ep is live (contract); lock_raw is paired at once, and this
        // CPU holds no lock.
        unsafe {
            let saved = (*ep).header.lock.lock_raw();
            (*ep).header.lock.unlock_raw(saved);
        }
    }
    // The server's context is its own again, and the resume reads the
    // claimant's deposit.
    // SAFETY: server is the running thread (contract); context_saved is an
    // atomic.
    unsafe {
        (*server)
            .context_saved
            .store(1, core::sync::atomic::Ordering::Relaxed);
    }
    RecvMiss::ParkRefused
}

/// Undo what [`park_in_slot`] set before its publish, once the server won its
/// record back: its save flag and its deadline.
///
/// # Safety
/// `server` is the running thread.
unsafe fn undo_slot_park(server: *mut ThreadControlBlock)
{
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "both accesses are to atomic fields of server, the running thread's valid TCB"
    )]
    // SAFETY: server is the running thread (contract); both are atomics.
    unsafe {
        (*server)
            .context_saved
            .store(1, core::sync::atomic::Ordering::Relaxed);
        (*server)
            .sleep_deadline
            .store(0, core::sync::atomic::Ordering::Relaxed);
    }
}

/// Move `evicted`, the receiver of the record `stamp` this CPU's `table` put
/// in transit in slot `index`, to the receive queue `queue` names, under that
/// endpoint's lock, unless a holder of the lock took it first. The parker's
/// publish into the slot then ends the transit.
///
/// The endpoint stays live until that publish: its dealloc runs
/// [`release_waiters`], which takes the record in transit under the lock and
/// then waits, holding no lock, for the transit to end. The send queue is
/// empty when the receiver is linked, which [`RecvQueue::link_evicted`]
/// checks; a caller may be queued when a holder of the lock took the record,
/// since a call that came after that take found no receiver.
///
/// # Safety
/// `queue` is the queue word of a record of `table` this CPU put in transit;
/// this CPU holds no lock, with interrupts off.
unsafe fn link_evicted(
    queue: *mut u8,
    table: &super::recv_park::RecvParkTable,
    index: usize,
    stamp: u64,
    evicted: *mut ThreadControlBlock,
)
{
    let ep = endpoint_of_key(queue);
    // SAFETY: the endpoint is live until the transit ends (above).
    let lock = unsafe { &(*ep).header.lock };
    // SAFETY: paired with unlock_raw below; no other lock is held.
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: ep is live and its lock held.
    let recv = unsafe { &mut (*ep).recv };
    // SAFETY: as above; the field is disjoint from recv.
    let send = unsafe { &(*ep).header.waiters };
    // SAFETY: as above.
    let round = unsafe { (*ep).recv_round };
    // SAFETY: this CPU put the record in transit, and holds the endpoint's
    // lock.
    let _ = unsafe { recv.link_evicted(table, index, stamp, evicted, send, round) };
    // SAFETY: paired with lock_raw above.
    unsafe { lock.unlock_raw(saved) };
}

/// The key a parked-receiver slot names `ep` by: the address of its receive
/// queue, carrying `ep`'s provenance over the whole retype slot, so that
/// [`endpoint_of_key`] turns it back into the endpoint.
fn park_key(ep: *mut EndpointState) -> *mut u8
{
    ep.wrapping_byte_add(core::mem::offset_of!(EndpointState, recv))
        .cast::<u8>()
}

/// The endpoint whose [`park_key`] `key` is.
fn endpoint_of_key(key: *mut u8) -> *mut EndpointState
{
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "a park key is an endpoint's address advanced by its recv field's offset, so \
                  stepping back gives the endpoint's own aligned address"
    )]
    key.wrapping_byte_sub(core::mem::offset_of!(EndpointState, recv))
        .cast::<EndpointState>()
}

/// CPU `cpu`'s parked-receiver table, for the scans of the receive queue.
fn recv_parked_of(cpu: usize) -> &'static super::recv_park::RecvParkTable
{
    // SAFETY: the scans pass a CPU below the boot CPU count, whose per-CPU
    // data the slab holds from boot.
    unsafe { crate::percpu::recv_parked_of(cpu) }
}

/// Claim a receiver of `recv` published in a CPU's slot (`hints`, its
/// endpoint's slot hints) for a call: on a machine of more than one NUMA node
/// the calling CPU's node's CPUs first ([`claim_slot_receiver_near`]), so a
/// call is served on its own node when a receiver is parked there; on one
/// node the scan is [`RecvQueue::claim_parked`]'s, in index order, the node
/// count's test its one added step.
///
/// # Safety
/// The endpoint's lock is held, with interrupts off, so the CPU stays this
/// one; `hints` are its slot hints.
#[inline]
unsafe fn claim_slot_receiver(
    recv: &RecvQueue,
    hints: &[crate::sync::atomic::AtomicU8],
) -> *mut ThreadControlBlock
{
    if crate::numa::node_count() > 1
    {
        // SAFETY: as this function's contract.
        return unsafe { claim_slot_receiver_near(recv, hints) };
    }
    // SAFETY: as this function's contract.
    unsafe { recv.claim_parked(hints, boot_cpu_count(), recv_parked_of) }
}

/// [`claim_slot_receiver`] on a machine of more than one NUMA node: the
/// calling CPU's node's CPUs first ([`RecvQueue::claim_parked_near`]), or,
/// for a CPU with no node, index order. Out of line, so the one-node call
/// path keeps its code.
///
/// # Safety
/// As [`claim_slot_receiver`].
#[inline(never)]
unsafe fn claim_slot_receiver_near(
    recv: &RecvQueue,
    hints: &[crate::sync::atomic::AtomicU8],
) -> *mut ThreadControlBlock
{
    let cpus = boot_cpu_count();
    if let Some(near) = crate::numa::cpu_node(crate::arch::current::cpu::current_cpu() as usize)
    {
        // SAFETY: as this function's contract.
        return unsafe {
            recv.claim_parked_near(hints, cpus, recv_parked_of, near, crate::numa::cpu_node)
        };
    }
    // SAFETY: as this function's contract.
    unsafe { recv.claim_parked(hints, cpus, recv_parked_of) }
}

/// Why a receive through `cap` may neither bind a sender of `ep` nor wait on
/// it, or `None` when it may. Read under `ep.lock`, which a free of a
/// capability does not hold: `cap`'s slot is read first and the count after
/// it, against the order the free writes them in (`recv_park` § Ordering).
fn receive_refused(ep: &EndpointState, cap: NamedCap<'_>) -> Option<RecvMiss>
{
    Refusal::of(|| cap.receivable(), || ep.has_receiver()).map(|refusal| match refusal
    {
        Refusal::NoReceiver => RecvMiss::NoReceiver,
        Refusal::Interrupted => RecvMiss::Interrupted,
    })
}

/// Receive on `ep` as `server` without parking (`SYS_IPC_RECV` try-once).
///
/// Returns `Ok(bound)` when a sender was waiting, bound as
/// [`endpoint_recv`] binds it; the caller this binding displaced (one still
/// bound from an earlier unreplied receive) is released only then, after
/// `ep.lock` drops. Returns [`RecvMiss::NoSender`] when no sender was
/// waiting, [`RecvMiss::NoReceiver`] when no capability with the Receive
/// right on the endpoint is left, and [`RecvMiss::Interrupted`] when another
/// is but `cap`, the one this receive came through, has left its slot, or a
/// call that carries it is ending its receives or has ended them
/// ([`NamedCap::receivable`]); each leaves `server`'s earlier binding in place,
/// so a later `SYS_IPC_REPLY` still reaches that caller.
///
/// # Safety
/// `ep` and `server` must be valid, and `server` must be the running thread;
/// `cap` is the capability with the Receive right on `ep` that the caller
/// resolved. Call with no scheduler lock and no `ep.lock` held.
pub unsafe fn endpoint_try_recv(
    ep: *mut EndpointState,
    cap: NamedCap<'_>,
    server: *mut ThreadControlBlock,
) -> Result<BoundSender, RecvMiss>
{
    // SAFETY: server is the running thread, in a syscall, whose interrupts are
    // masked, and a receive that parks no thread publishes none.
    unsafe { crate::sched::turn::keep_own_turn(server) };
    // SAFETY: ep validated by caller.
    let ep = unsafe { &mut *ep };
    // SAFETY: paired with unlock_raw below.
    let saved = unsafe { ep.header.lock.lock_raw() };
    let bound = if let Some(gone) = receive_refused(ep, cap)
    {
        Err(gone)
    }
    else
    {
        // SAFETY: server is the running thread; ep.lock held.
        unsafe { bind_next_sender(ep, server) }.ok_or(RecvMiss::NoSender)
    };
    // SAFETY: paired with lock_raw above.
    unsafe { ep.header.lock.unlock_raw(saved) };
    let (bound, displaced) = bound?;
    // SAFETY: the rebind's swap claimed `displaced`; no lock held.
    unsafe { release_displaced_caller(displaced) };
    Ok(bound)
}

/// Claim the caller bound in `server.reply_tcb` for a reply.
///
/// Claims the reply binding (CAS `server.reply_tcb` from the bound caller to
/// null) and returns the claimed caller, before anything reads it: the claim
/// is what keeps the caller live, because its `wake_in_flight` pin, set when
/// its park published the binding, now waits for this claimant's wake, and a
/// `dealloc_object(Thread)` of the caller waits for that pin before it frees
/// the TCB. The CAS win makes the syscall layer the episode's sole depositor,
/// so it MUST stage the reply (or the `IPC_REPLY_TRANSFER_FAILED` sentinel)
/// in the caller's `ipc_msg`, stamp the disposition (REPLY, or
/// `fault_outcome` and the episode for a `BlockedOnFault` caller), and then
/// wake it with `enqueue_and_wake`. Returns `None` if no binding exists or a
/// concurrent claimant won.
///
/// # Safety
/// `server` must be the calling thread's valid TCB. Call with no scheduler or
/// endpoint lock held.
pub unsafe fn endpoint_reply(server: *mut ThreadControlBlock) -> Option<*mut ThreadControlBlock>
{
    // SAFETY: server validated by syscall layer; reply_tcb field always valid in TCB.
    let caller = unsafe {
        (*server)
            .reply_tcb
            .load(core::sync::atomic::Ordering::Acquire)
    };
    if caller.is_null()
    {
        return None;
    }
    // CAS-claim the reply slot: `cancel_ipc_block` and the
    // `dealloc_object(Thread)` client and server arms CAS this slot
    // independently of `ep.lock`. A plain load+store would let one of
    // them clear `reply_tcb` between our load and store while we still
    // proceed to wake `caller` — yielding two `enqueue_and_wake` calls
    // on the same client and a double-enqueue. See issue #117.
    // SAFETY: server validated.
    if unsafe {
        (*server)
            .reply_tcb
            .compare_exchange(
                caller,
                core::ptr::null_mut(),
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
            )
            .is_err()
    }
    {
        // A concurrent `cancel_ipc_block`, timed call's expiry, or dealloc
        // arm already cleared the slot; it owns the wake (and the client may
        // already be Stopped or Exited).
        return None;
    }
    // The CAS win ends the call's episode, so a timed call's entry goes now,
    // before the wake: a later timed park of the caller arms a new one.
    // SAFETY: the CAS claimed caller, whose wake_in_flight pin keeps it live.
    unsafe { crate::ipc::cancel_timed_entry(caller) };

    // `caller.wake_in_flight` was set to 1 when the caller became
    // BlockedOnReply or BlockedOnFault (in endpoint_call / endpoint_recv,
    // before publishing `reply_tcb`); the claimant's enqueue_and_wake clears
    // it once the wake commits. We won the reply_tcb CAS above, so no other
    // claimant (dealloc / cancel) touches the caller, and its dealloc waits
    // for that wake. See core/kernel/docs/scheduling-internals.md § Cross-CPU
    // TCB Ownership.
    Some(caller)
}

// ── The end of the receives when a Receive capability goes ───────────────────

/// Give the endpoint that `freed` is on to the reaper ([`crate::cap::reaper`])
/// when it has a waiter, `freed` being the reference of the endpoint's last slot
/// with the Receive right ([`FreedRef::receives`]), whose capability had been
/// sent. The reaper releases every waiter: each returns `NoReceiver`
/// ([`release_waiters`]). Returns whether the reference went with the endpoint;
/// the caller still owns it otherwise.
///
/// The waiters of a sent capability's endpoint are its sender's to choose, so
/// the thread that frees the last Receive capability does not release them. A
/// thread that made the capability itself does, a batch at a time
/// (`kernel_teardown`).
///
/// Called before the release of the reference, once the caller holds no lock,
/// by `cap::object::release_freed`, after the wakes of the receivers whose
/// receives came through the capability ([`wake_freed`]), when none of them is
/// left; by the delete of a capability that no receive came through (after those
/// wakes, a delete goes to [`leave_unreceived`]); and by a dying `CSpace`'s
/// release of its slots, which owes no such wakes: every thread bound to it was
/// stopped first, so no receive through one of its capabilities is left.
///
/// The free whose decrement made `receivers` zero is one free, so one caller has
/// the waiters released. Another free's wakes can run beside that; each waiter is
/// claimed once, by either.
///
/// # Safety
/// `freed` must carry a reference the caller owns and keeps until this
/// returns, and gives up when this returns `true`. Call with no
/// `DERIVATION_LOCK`, `CSpace`, IPC, scheduler, or sleep-list lock held, where
/// interrupts may be taken.
#[cfg(not(test))]
pub unsafe fn end_receives(freed: FreedRef) -> bool
{
    debug_assert!(
        freed.receives().last,
        "end_receives: of the last Receive capability"
    );
    // One syscall can come here for many endpoints (a revoke's batch), each after
    // a cut of the endpoint's receives, so a window precedes each.
    crate::cap::object::interrupt_window();
    // SAFETY: a reference that ends receives is an endpoint's; the rest is the
    // contract.
    unsafe { leave_unreceived(freed.object()) }
}

/// Give the endpoint `endpoint` to the reaper, with the caller's reference, when
/// no Receive capability on it is left and it has a waiter; returns whether it
/// did.
///
/// It asks the endpoint, and not what a free owed: a delete that woke the ended
/// receivers first, with pauses in between, comes here after them. Two threads
/// can then find the same endpoint without a receiver, and both give it up, which
/// [`hand_over`](crate::cap::reaper::hand_over) allows.
///
/// # Safety
/// `endpoint` is the header of a live endpoint, on which the caller owns a
/// reference that it gives up when this returns `true`. The rest is as for
/// [`end_receives`].
#[cfg(not(test))]
pub unsafe fn leave_unreceived(
    endpoint: core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
) -> bool
{
    // SAFETY: the caller's reference keeps the endpoint live (contract).
    let Some(state) = (unsafe { endpoint_of(endpoint) })
    else
    {
        return false;
    };
    // SAFETY: a non-null state is the endpoint's, live with it.
    if unsafe { (*state).has_receiver() } || !unsafe { has_waiter(state) }
    {
        return false;
    }
    // SAFETY: the reference is the caller's, which gives it up with `true`; no
    // lock is held (contract), and no Receive capability on the endpoint is
    // left.
    unsafe { crate::cap::reaper::hand_over(endpoint) };
    true
}

/// The state of `endpoint`, or `None` when it has none.
///
/// # Safety
/// `endpoint` is an endpoint's header, on which a reference is held.
#[cfg(not(test))]
unsafe fn endpoint_of(
    endpoint: core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
) -> Option<*mut EndpointState>
{
    let wrapper = endpoint
        .as_ptr()
        .cast::<crate::cap::object::EndpointObject>();
    // SAFETY: the header is at offset 0 of its EndpointObject, live by the
    // reference (contract).
    let state = unsafe { (*wrapper).state };
    (!state.is_null()).then_some(state)
}

/// End the receives that the free of a Receive capability owes an end
/// ([`FreedRef::receives`]), as [`cut_receives`] does, `freed` being the
/// reference its slot held. The wakes come with the release of the reference
/// ([`wake_freed`], `cap::object::teardown::release_deleted`).
///
/// Every receive that waits on the endpoint ends, whichever capability it came
/// through: with `Interrupted` while another Receive capability is left, and a
/// receiver that still holds one receives again; with `NoReceiver` when none is.
/// A receive that resolved the capability before the free and has not parked
/// ends the same way ([`endpoint_recv`]), so once this returns, no receive made
/// through that capability takes a call. A revoke on another CPU waits for that
/// (`cap::owed`).
///
/// A capability that no receive came through ends none, so a server that was
/// sent one and never received through it pays nothing to pass it on or delete
/// it, however many threads its sender keeps waiting on the endpoint. A call that
/// carries a capability ends its receives before it sends
/// (`syscall::ipc::end_carried_receives`), so the transfer of its message, which
/// can run in the receiving server's thread, never owes this.
///
/// # Safety
/// The reference is the caller's, which keeps it. Call as for
/// [`end_receives`].
#[cfg(not(test))]
pub unsafe fn cut_freed(freed: FreedRef)
{
    // A cut opens no window before its first full batch, and one syscall can make
    // many (a revoke whose batch holds capabilities on many endpoints), so each is
    // preceded by one: interrupts are masked for one batch at a time.
    crate::cap::object::interrupt_window();
    // SAFETY: the reference is held (contract).
    if let Some(state) = unsafe { endpoint_of(freed.object()) }
    {
        // SAFETY: the reference keeps the endpoint live.
        unsafe { cut_receives(state) };
    }
}

/// Wake receivers whose receives [`cut_freed`] ended, as many as [`wake_ended`]
/// does with `room`, which is lowered by their number, and give the endpoint to the
/// reaper, with the reference, when others are left; returns whether it did.
///
/// The holders of the endpoint choose how many receivers wait, so an entry of a
/// syscall wakes one batch of them, over every endpoint whose receives it ended
/// ([`super::DRAIN_BATCH_WAITERS`]), and at most one more a cut, and the reaper
/// wakes the rest. The endpoint can be queued there already, for another free or for
/// a delete that stopped: the reaper wakes every receiver whose receive was ended
/// before it takes the endpoint, so what it does for the one it does for both
/// ([`hand_over`](crate::cap::reaper::hand_over)). It finds from the endpoint
/// whether the other waiters are to be released too.
///
/// # Safety
/// As for [`end_receives`], of a reference whose receives are cut.
#[cfg(not(test))]
pub unsafe fn wake_freed(freed: FreedRef, room: &mut u32) -> bool
{
    // As in `cut_freed`.
    crate::cap::object::interrupt_window();
    // SAFETY: contract.
    unsafe { wake_or_leave(freed.object(), room) }
}

/// End every receive that waited on `endpoint` before the caller barred a Receive
/// capability on it that it is about to send
/// ([`SlotHeader::bar`](crate::cap::slot_header::SlotHeader::bar)), and wake
/// receivers of them, as many as [`wake_freed`] does with `room`: when others are
/// left, the reaper wakes them, and has the caller's reference. Returns whether it
/// has.
///
/// # Safety
/// `endpoint` is an endpoint's header, on which the caller owns a reference that it
/// gives up when this returns `true`. The rest is as for [`end_receives`].
#[cfg(not(test))]
#[cold]
#[inline(never)]
pub unsafe fn interrupt_receives(
    endpoint: core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
    room: &mut u32,
) -> bool
{
    // SAFETY: the reference is held (contract).
    let Some(state) = (unsafe { endpoint_of(endpoint) })
    else
    {
        return false;
    };
    // SAFETY: the reference keeps the endpoint live.
    unsafe { cut_receives(state) };
    // SAFETY: contract.
    unsafe { wake_or_leave(endpoint, room) }
}

/// Wake receivers of `endpoint` whose receives were ended, as many as
/// [`wake_ended`] does with `room`, and give it to the reaper with the caller's
/// reference when others are left; returns whether it did.
///
/// # Safety
/// As for [`interrupt_receives`].
#[cfg(not(test))]
unsafe fn wake_or_leave(
    endpoint: core::ptr::NonNull<crate::cap::object::KernelObjectHeader>,
    room: &mut u32,
) -> bool
{
    // SAFETY: the reference is held (contract).
    let Some(state) = (unsafe { endpoint_of(endpoint) })
    else
    {
        return false;
    };
    // SAFETY: the reference keeps the endpoint live.
    let left = unsafe { wake_ended(state, &mut 0, room) };
    if left
    {
        // SAFETY: the reference is the caller's, which gives it up with `true`; no
        // lock is held (contract).
        unsafe { crate::cap::reaper::hand_over(endpoint) };
    }
    left
}

/// End every receive that waited on `ep` before the caller freed a Receive
/// capability on it, or barred one it is about to send: once this returns, no
/// call is given to one of them. The receivers parked in the CPUs' slots, at
/// most one a CPU, are claimed and woken; the queued ones are ended all at
/// once, by the round, and are [`wake_ended`]'s to wake
/// ([`RecvQueue::next_cut`], which says which receives that is). So this takes
/// a time that no holder of the endpoint chooses, and the caller has those woken
/// next. Queued callers stay queued. A receive through another
/// capability that begins meanwhile may be ended too, once, and receives again.
///
/// # Safety
/// `ep` must be a live endpoint's `EndpointObject::state` pointer, whose
/// provenance covers the slot hints after the state ([`hints`]), kept live
/// until this returns by a reference of the caller's. Call as for
/// [`end_receives`].
#[cfg(not(test))]
#[cold]
unsafe fn cut_receives(ep: *mut EndpointState)
{
    // The free's or the bar's change of the slot's header, a read-modify-write
    // that came before, is ordered by this fence before the cut's reads of the
    // hints and the slots: a receiver those miss reads the change after its
    // publish and withdraws (recv_park § Ordering).
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    // SAFETY: ep names the live endpoint with provenance over its slot
    // (contract).
    let hints = unsafe { hints(ep) };
    let mut cut = Cut::new();
    let claim = |state: &mut EndpointState| {
        // SAFETY: wake_claimed calls this under ep.lock; hints and recv_round
        // are the endpoint's.
        unsafe {
            state.recv.next_cut(
                &mut cut,
                &mut state.recv_round,
                hints,
                boot_cpu_count(),
                recv_parked_of,
            )
        }
    };
    // SAFETY: contract; a claimed receiver's episode is the claimant's.
    unsafe { wake_claimed(ep, claim) };
}

/// Wake receivers whose receives a cut ended ([`cut_receives`]) and that no other
/// thread has woken, `room` at most, which is lowered by their number, in one hold
/// of `ep.lock`; returns whether one is left. `room` is
/// [`super::DRAIN_BATCH_WAITERS`] at most, and at 0 one is woken still when it has
/// waited through very many cuts ([`RecvQueue::take_ended`]).
///
/// `at` is 0 at the first call of a walk and only this function's between two; it
/// is 0 again once none is left. It holds which cuts had been made when the walk
/// began, so that those made since prolong nothing. A walk begun again at 0 wakes
/// what is left, and what those later cuts ended.
///
/// # Safety
/// As for [`cut_receives`], but that interrupts need not be taken.
#[cfg(not(test))]
pub unsafe fn wake_ended(ep: *mut EndpointState, at: &mut u64, room: &mut u32) -> bool
{
    // SAFETY: ep is live (contract).
    let lock = unsafe { &(*ep).header.lock };
    // SAFETY: paired with unlock_raw below; no other lock is held (contract).
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: ep is live and ep.lock is held.
    let state = unsafe { &mut *ep };
    // One past the round, so that 0 is no round's.
    let before = at
        .checked_sub(1)
        .and_then(|round| u32::try_from(round).ok())
        .unwrap_or(state.recv_round);
    let disposition = ended_disposition(state);
    let wake = |tcb| {
        // SAFETY: claimed under ep.lock, which is held.
        unsafe { wake_claimed_one(disposition, tcb) };
    };
    // SAFETY: ep.lock is held.
    let left = unsafe { state.recv.take_ended(before, room, wake) };
    *at = if left
    {
        u64::from(before).saturating_add(1)
    }
    else
    {
        0
    };
    // SAFETY: `saved` is this hold's flags.
    unsafe { lock.unlock_raw(saved) };
    left
}

/// What a receive that a cut ended returns with: `INTERRUPTED`, or `NO_RECEIVER`
/// once no Receive capability on the endpoint is left, as a receive that begins
/// then fails.
#[cfg(not(test))]
fn ended_disposition(state: &EndpointState) -> u8
{
    if state.has_receiver()
    {
        crate::sched::thread::PARK_DISPOSITION_INTERRUPTED
    }
    else
    {
        crate::sched::thread::PARK_DISPOSITION_NO_RECEIVER
    }
}

/// Wake `tcb`, a receiver whose receive a cut ended: its park is stamped
/// `disposition` ([`ended_disposition`]), and a timed park's sleep-list entry goes
/// with it. It is pinned and woken as [`release_waiters`] does.
///
/// # Safety
/// The caller claimed the park episode of `tcb` under the lock of the endpoint it
/// waited on, which it holds. No scheduler or sleep-list lock is held.
#[cfg(not(test))]
unsafe fn wake_claimed_one(disposition: u8, tcb: *mut ThreadControlBlock)
{
    // SAFETY: tcb is a valid TCB whose park episode the caller claimed under
    // ep.lock (contract); this is its one stamp.
    unsafe { crate::sched::thread::stamp_park_deposit(tcb, disposition) };
    // SAFETY: as above, its deposit stamped; ep.lock is held.
    unsafe { wake_drained(tcb) };
}

/// Wake each receiver `claim` claims under `ep.lock`, until it claims none, as
/// [`wake_claimed_one`] does.
///
/// The lock is held for [`super::DRAIN_BATCH_WAITERS`] receivers at a time
/// ([`super::drain_in_batches`]). No transit is waited for, since nothing is
/// freed after it: the endpoint's dealloc does ([`release_waiters`]).
///
/// # Safety
/// As for [`cut_receives`]; `claim` returns a receiver whose park episode it
/// claimed under the lock, or null once it has no more.
#[cfg(not(test))]
unsafe fn wake_claimed(
    ep: *mut EndpointState,
    mut claim: impl FnMut(&mut EndpointState) -> *mut ThreadControlBlock,
)
{
    // SAFETY: ep is live (contract).
    let lock = unsafe { &(*ep).header.lock };
    let ended = core::cell::Cell::new(false);
    let release_next = || {
        // SAFETY: ep is live; ep.lock is held while the drain calls this.
        let state = unsafe { &mut *ep };
        let tcb = claim(state);
        if tcb.is_null()
        {
            ended.set(true);
            return;
        }
        // SAFETY: the claim just took its park episode under ep.lock (contract),
        // which is held.
        unsafe { wake_claimed_one(ended_disposition(state), tcb) };
    };
    // SAFETY: paired with unlock_raw below; no other lock is held (contract).
    let mut saved = unsafe { lock.lock_raw() };
    // SAFETY: ep.lock is held with flags `saved` and no other lock;
    // interrupts may be taken (contract); receivers that join while the lock
    // is dropped do not prolong the drain (next_cut).
    unsafe { super::drain_in_batches(lock, &mut saved, || !ended.get(), release_next) };
    // SAFETY: `saved` is the flags of the drain's last hold of this lock.
    unsafe { lock.unlock_raw(saved) };
}

/// Wake `tcb`, a waiter a drain claimed and stamped: end a timed park's
/// sleep-list entry with its episode, pin the thread for the wake (#160;
/// cleared by `enqueue_and_wake`), and wake it.
///
/// # Safety
/// `tcb` is a valid TCB whose park episode the caller claimed under
/// `ep.lock`, which it holds, and stamped, and has not woken; no scheduler or
/// sleep-list lock is held.
unsafe fn wake_drained(tcb: *mut ThreadControlBlock)
{
    // SAFETY: tcb's park episode is the caller's claim, not yet woken; no
    // sleep-list lock is held.
    unsafe { crate::ipc::cancel_timed_entry(tcb) };
    // SAFETY: tcb is a valid TCB; ep.lock held.
    unsafe {
        (*tcb)
            .wake_in_flight
            .store(1, core::sync::atomic::Ordering::Release);
    }
    // SAFETY: tcb is a valid, initialised TCB.
    let target_cpu = unsafe { crate::sched::select_target_cpu(tcb) };
    // SAFETY: tcb is a valid TCB; target_cpu came from select_target_cpu.
    unsafe { crate::sched::enqueue_and_wake(tcb, target_cpu) };
}

/// Whether `ep`, which has no receiver left, has a waiter: read under
/// `ep.lock`, after which none joins ([`release_waiters`]). One that a
/// concurrent claim or withdrawal takes meanwhile may be counted.
///
/// # Safety
/// As for [`release_waiters`].
#[cfg(not(test))]
unsafe fn has_waiter(ep: *mut EndpointState) -> bool
{
    // SAFETY: ep is live (contract).
    let lock = unsafe { &(*ep).header.lock };
    // SAFETY: paired with unlock_raw below; no other lock is held (contract).
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: ep is live and its lock is held.
    let waits = unsafe { has_waiter_locked(ep) };
    // SAFETY: `saved` is this hold's flags.
    unsafe { lock.unlock_raw(saved) };
    waits
}

/// Whether a caller or a receiver waits on `ep`, queued or published in a CPU's
/// parked-receiver slot.
///
/// # Safety
/// `ep` is a live endpoint's `EndpointObject::state` pointer, whose lock the
/// caller holds.
unsafe fn has_waiter_locked(ep: *mut EndpointState) -> bool
{
    // SAFETY: ep names the live endpoint with provenance over its slot
    // (contract).
    let hints = unsafe { hints(ep) };
    // SAFETY: ep is live and its lock is held (contract).
    let state = unsafe { &*ep };
    !state.header.waiters.is_empty()
        || !state.recv.is_empty()
        // SAFETY: as above; hints are the endpoint's.
        || unsafe { state.recv.has_parked(hints, boot_cpu_count(), recv_parked_of) }
}

/// Release every thread queued on `ep`, which no thread can receive on
/// again: each queued caller with its park stamped
/// [`PARK_DISPOSITION_NO_RECEIVER`](crate::sched::thread::PARK_DISPOSITION_NO_RECEIVER)
/// (a queued fault delivery with `FAULT_OUTCOME_NO_RECEIVER`, so the fault is
/// unhandled), and each parked receiver the same way; a timed park's sleep-list
/// entry goes with it, and `send_nonempty` is republished. The senders go
/// first, then the receivers published in the CPUs' parked-receiver slots,
/// live or in transit ([`RecvQueue::claim_parked`]), until a scan of the
/// tables finds none, then the queued receivers in their order. Once it holds
/// no lock, the drain waits for
/// every transit of a receiver to this endpoint to end
/// ([`RecvQueue::wait_transits`]), so the endpoint's dealloc frees nothing an
/// evicting CPU still reaches.
///
/// Run by the endpoint's dealloc ([`endpoint_drop`]), where no slot names the
/// endpoint, so none with the Receive right does. The delete of the last Receive
/// capability by the thread that made it, the reaper, for an endpoint handed to it
/// ([`end_receives`]), and a dying `CSpace`'s release of its slots make the
/// batches themselves (`kernel_teardown`).
///
/// Each waiter is popped from its queue under `ep.lock` (its episode claim),
/// pinned (`wake_in_flight = 1`, the #160 discipline, so a
/// `dealloc_object(Thread)` that finds it gone from the queue waits at its
/// wake-in-flight gate for this drain's `enqueue_and_wake` rather than free
/// the TCB under it), stamped, and woken, all in one hold of the lock, as
/// core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 5 allows.
/// The drain holds the lock for [`super::DRAIN_BATCH_WAITERS`] waiters at a
/// time ([`release_waiters_batch`]) and opens an interrupt window between
/// batches: the waiters it has not reached stay queued
/// and unclaimed meanwhile, so a canceller, a timed park's expiry or the
/// waiter's own dealloc claims one by its usual removal under `ep.lock`, and
/// no thread joins either queue, since a call or a receive reads
/// [`EndpointState::receivers`] under the lock and that count's zero is
/// final. A receiver that publishes in its slot after the drain's scan reads
/// that zero after its publish and withdraws (core/kernel/docs/ipc-internals.md
/// § Wait Queues). Two drains of one endpoint (two releases that each read
/// zero) take turns at the queues; each pop or slot claim is one claim.
///
/// # Safety
/// `ep` must be a live endpoint's `EndpointObject::state` pointer, whose
/// provenance covers the slot hints after the state ([`hints`]), with no
/// receiver left, live until this returns. Call with no `DERIVATION_LOCK`,
/// `CSpace`, IPC, scheduler, or sleep-list lock held, where interrupts may be
/// taken.
pub unsafe fn release_waiters(ep: *mut EndpointState)
{
    // SAFETY: the caller's contract, which holds until every batch is made.
    while unsafe { release_waiters_batch(ep) }
    {
        crate::cap::object::interrupt_window();
    }
}

/// Release one batch of the waiters of `ep`, as [`release_waiters`] says, in
/// one hold of `ep.lock`; returns whether one may be left. The batch that
/// leaves none waits out the transits.
///
/// # Safety
/// As for [`release_waiters`], but that interrupts need not be taken.
pub unsafe fn release_waiters_batch(ep: *mut EndpointState) -> bool
{
    // SAFETY: ep is live (contract).
    let lock = unsafe { &(*ep).header.lock };
    debug_assert!(
        // SAFETY: ep is live (contract); receivers is atomic.
        !unsafe { (*ep).has_receiver() },
        "release_waiters: the endpoint still has a receiver"
    );
    // SAFETY: ep names the live endpoint with provenance over its slot
    // (contract).
    let hints = unsafe { hints(ep) };
    // SAFETY: paired with the unlock_raw below; no other lock is held.
    let saved = unsafe { lock.lock_raw() };
    // The receivers parked in the CPUs' tables go before the queued ones:
    // while a CPU's first receiver of the endpoint stays in its slot, the
    // receivers that queued behind it from that CPU follow it. Once a scan
    // finds none in the tables, the queue goes first.
    let mut tables_drained = false;
    let mut left = true;
    for _ in 0..super::DRAIN_BATCH_WAITERS
    {
        // SAFETY: ep is live and ep.lock is held.
        left = unsafe { has_waiter_locked(ep) };
        if !left
        {
            break;
        }
        // SAFETY: as above, and a waiter is there.
        unsafe { release_waiter(ep, hints, &mut tables_drained) };
    }
    // SAFETY: `saved` is this hold's flags.
    unsafe { lock.unlock_raw(saved) };
    if !left
    {
        // No lock is held.
        RecvQueue::wait_transits(hints, boot_cpu_count(), recv_parked_of);
    }
    left
}

/// Claim, stamp and wake the next waiter of `ep` for [`release_waiters_batch`]:
/// a sender, then a receiver parked in a CPU's table until a scan of them has
/// found none (`tables_drained`), then a queued one.
///
/// # Safety
/// As for [`release_waiters_batch`], with `ep.lock` held and a waiter there;
/// `hints` are the endpoint's.
unsafe fn release_waiter(
    ep: *mut EndpointState,
    hints: &[crate::sync::atomic::AtomicU8],
    tables_drained: &mut bool,
)
{
    // SAFETY: ep is live and its lock held (contract).
    let state = unsafe { &mut *ep };
    let sender = !state.header.waiters.is_empty();
    let tcb = if sender
    {
        // SAFETY: as above.
        let tcb = unsafe { state.header.waiters.pop() };
        // SAFETY: as above; ep.lock serialises every send-queue writer.
        unsafe { state.refresh_send_ready() };
        tcb
    }
    else
    {
        let mut tcb = core::ptr::null_mut();
        if !*tables_drained
        {
            // SAFETY: as above; hints are the endpoint's.
            tcb = unsafe {
                state
                    .recv
                    .claim_parked(hints, boot_cpu_count(), recv_parked_of)
            };
            *tables_drained = tcb.is_null();
        }
        if tcb.is_null()
        {
            // SAFETY: as above.
            tcb = unsafe { state.recv.pop_any() };
        }
        if tcb.is_null()
        {
            // A receiver has_waiter_locked saw published after the tables' scan.
            // SAFETY: as above; hints are the endpoint's.
            tcb = unsafe {
                state
                    .recv
                    .claim_parked(hints, boot_cpu_count(), recv_parked_of)
            };
        }
        tcb
    };
    if tcb.is_null()
    {
        // The receiver has_waiter_locked saw in a slot withdrew, or a lock-free
        // call claimed it, meanwhile.
        return;
    }
    // A queued fault sender (its handler never received) takes the
    // no-receiver kill outcome when woken (its copy fault fails the syscall,
    // its upcall is dropped): its resume runs the fault helper, which reads
    // `fault_outcome`. A caller or a receiver gets NO_RECEIVER, so its
    // syscall's resume returns the error instead of reading the deposit.
    let kind = if sender
    {
        // SAFETY: tcb is a valid TCB whose park this drain has claimed by
        // popping it under ep.lock.
        unsafe { crate::sched::thread::ParkKind::of_sender(tcb) }
    }
    else
    {
        crate::sched::thread::ParkKind::Call
    };
    // SAFETY: tcb is a valid TCB whose park episode this drain has
    // claimed under ep.lock; exactly one stamp per episode.
    unsafe { crate::sched::thread::stamp_no_receiver_deposit(tcb, kind) };
    // SAFETY: tcb's park episode was just claimed under ep.lock, which is
    // held, and stamped; it is not yet woken.
    unsafe { wake_drained(tcb) };
}

/// Tear down `ep`, whose last reference is gone: detach it from the wait set
/// that holds it, if any
/// ([`detach_dying_source`](crate::ipc::wait_set::detach_dying_source)), and
/// release every waiter ([`release_waiters`]). The caller frees the endpoint
/// afterwards.
///
/// # Safety
/// As for [`release_waiters`], and the endpoint's last reference is gone.
pub unsafe fn endpoint_drop(ep: *mut EndpointState)
{
    // SAFETY: ep is live (contract).
    let lock = unsafe { &(*ep).header.lock };
    // SAFETY: paired with the unlock_raw below.
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: ep is live until the caller's free, its last reference gone;
    // ep.lock is held, and no other lock.
    unsafe {
        crate::ipc::wait_set::detach_dying_source(Source::of(ep));
    }
    // SAFETY: `saved` is this hold's flags.
    unsafe { lock.unlock_raw(saved) };
    // SAFETY: the caller's contract; no lock is held.
    unsafe { release_waiters(ep) };
}
