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
//! call/reply model is docs/ipc-design.md § The Call/Reply Model. How a wait at an
//! endpoint ends, and why a queue can hold a thread whose wait is over, is
//! core/kernel/docs/wait-protocol.md.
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
//! `endpoint_reply` takes no lock: it claims `reply_tcb`, and then ends the
//! caller's wait by its word. Every other access to a queue or a slot (a thread
//! that leaves, a drain) holds the owning endpoint's `ep.lock`. Callers enter with
//! no scheduler lock held (lock order: core/kernel/docs/scheduling-internals.md
//! § Lock Hierarchy). A server's `reply_tcb` is claimed by compare-exchange
//! (`endpoint_reply`, `take_caller_back`, teardown) or by an
//! atomic swap (the `SYS_IPC_REPLY` failure path, the release of an unreplied
//! caller at receive entry, and the receive's rebind, which displaces the
//! earlier binding as it publishes the next); the claim protocol is in
//! core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership, and the swap claim
//! in core/kernel/docs/ipc-internals.md § Receive Path (Server).

use super::pass::{PAST_PER_HOLD, Pass, Past, pause, round_before};
use super::recv_park::{Cut, Refusal};
use super::recv_park::{ParkChoice, RecvQueue, Settle, recv_park_hint_bytes};
use super::source::Source;
use super::source::{LevelWidth, SourceHeader, SourceShape, WaitSetLink, WaitSource};
use super::wait_set::SetPass;
use crate::cap::cspace::NamedCap;
use crate::cap::freed_ref::FreedRef;
use crate::sched::thread::{IpcThreadState, ThreadControlBlock, WaitResult};
use crate::sched::wait_word::Named;
use crate::sched::{WaitCommit, WakeHint};

// ── EndpointState ─────────────────────────────────────────────────────────────

/// Kernel state backing an Endpoint capability.
///
/// The send queue is a [`WaitQueue`] and the receive queue a [`RecvQueue`]
/// over one: each O(1) to remove any thread from, which a thread whose wait is
/// over, or who ended it, does; a receiver published in its CPU's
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
/// it queues, ends the state with the two rounds.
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
    /// receive has ended, which no call takes and [`wake_ended`] wakes. A wake takes a
    /// batch and may leave the rest to the reaper, so a receiver's round can trail this
    /// one by many cuts, though by far less than half of the count
    /// ([`RecvQueue::take_ended`] gives the bound). Guarded by `lock`.
    pub recv_round: u32,
    /// The round for the events that go past threads whose waits are over
    /// ([`pass`](super::pass)), of both queues. Guarded by `lock`.
    pub round: u32,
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
// boot of up to 160 CPUs debits one 128-byte bin per endpoint.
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
/// one 128-byte bin up to 160 CPUs, one 512-byte bin up to 1696, and whole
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
            round: 0,
            receivers: crate::sync::atomic::AtomicU32::new(0),
        }
    }

    /// The result of a receive that ends with its capability: `Interrupted`, or
    /// `NoReceiver` once no Receive capability is left, as a receive that begins
    /// then fails.
    #[cfg(not(test))]
    fn end_of_receives(&self) -> WaitResult
    {
        if self.has_receiver()
        {
            WaitResult::Interrupted
        }
        else
        {
            WaitResult::NoReceiver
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

/// End the wait of `caller`, which this thread has just taken off `server`'s reply
/// slot, and remove its deadline. When this returns true, the thread owes the
/// caller its result and its wake. False when another event had ended the wait: the
/// caller has its turn back and is let go, and this thread touches it no more.
///
/// # Safety
/// `caller` is the TCB that this thread's claim of `server.reply_tcb` took off;
/// `server` is live, as this thread or as the thread it tears down. No scheduler
/// lock, no sleep-list lock and no thread's lock is held.
pub(crate) unsafe fn end_call(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
) -> bool
{
    // SAFETY: the word names a server until this thread changes it, which keeps
    // the caller live; the word is atomic.
    if unsafe { (*caller).wait.end_bound() }
    {
        // SAFETY: this ended the caller's wait, and has not woken it; no
        // sleep-list lock is held (contract).
        unsafe { crate::ipc::cancel_timed_entry(caller) };
        return true;
    }
    // SAFETY: the contract is this callee's, and the wait is over.
    unsafe { let_caller_go(server, caller) };
    false
}

/// Let go of `caller`, whose wait another event ended while this thread took it
/// off `server`'s reply slot: give it its turn back, take `server`'s name off it
/// under its lock, so that nobody takes the caller back from a server that is gone
/// ([`take_caller_back`]), and then unbind it, the last touch of the caller.
///
/// # Safety
/// As for [`end_call`], with the caller's wait over.
#[cold]
#[inline(never)]
unsafe fn let_caller_go(server: *mut ThreadControlBlock, caller: *mut ThreadControlBlock)
{
    // SAFETY: both are live, the caller until it is unbound below, and this thread
    // won server's binding of it (contract).
    unsafe { crate::sched::turn::reclaim_turn(server, caller) };
    // SAFETY: caller is live until it is unbound below.
    let lock = unsafe { &(*caller).sched_lock };
    // SAFETY: as above.
    let wait = unsafe { &(*caller).wait };
    // SAFETY: no thread's lock is held (contract); paired with the unlock below.
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: caller is live; the binding is written under its held sched_lock.
    unsafe { (*caller).blocked_on_object = core::ptr::null_mut() };
    // SAFETY: paired with the lock_raw above.
    unsafe { lock.unlock_raw(saved) };
    wait.unbind();
}

/// Take `caller`, whose wait at its server is over, off that server's reply slot,
/// with what is left of its turn. When the server has the caller in hand already,
/// or has let it go, there is nothing to take: the server lets the caller go
/// itself ([`end_call`]), which whoever needs the caller unbound waits for.
///
/// # Safety
/// `caller` is a valid TCB whose `sched_lock` is held and whose wait is over. Its
/// binding is that wait's: it is `Blocked`, or the caller of this is the thread
/// itself, which named or committed the wait and so wrote it.
#[expect(
    clippy::cast_ptr_alignment,
    reason = "the binding of a thread a server has names the server's ThreadControlBlock, which \
              its creator placed at an 8-aligned offset of its Thread retype slot"
)]
pub(crate) unsafe fn take_caller_back(caller: *mut ThreadControlBlock)
{
    // SAFETY: caller is valid (contract).
    let wait = unsafe { &(*caller).wait };
    // SAFETY: caller is valid; the binding is read under its held sched_lock.
    let server = unsafe { (*caller).blocked_on_object }.cast::<ThreadControlBlock>();
    if !wait.is_bound() || server.is_null()
    {
        return;
    }
    // SAFETY: the binding names a server that has yet to take its name off, which
    // it does under the held lock before it lets the caller go, so it is live.
    if unsafe { crate::sched::turn::claim_as_caller(server, caller) }
    {
        wait.unbind();
    }
}

/// Copy the message staged in `src`'s `ipc_msg` into `dst`'s: its header,
/// its `data_count` data words, and its `cap_count` handles, never the whole
/// [`Message`](super::message::Message).
///
/// # Safety
/// `src` and `dst` must be distinct valid TCBs; the caller owns `dst`'s
/// `ipc_msg`, as `dst` itself or as who ended its wait, and no thread writes `src`'s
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

/// The wake a call owes the thread whose wait it ended. The caller MUST make it
/// with no lock held, where `select_wake_target` places it under `hint`; until then
/// it keeps the thread allocated.
#[must_use = "a thread whose wait has ended runs only once it is woken"]
#[derive(Clone, Copy)]
pub struct CallWake
{
    /// The thread: its wait is over, and it is on no queue and in no slot.
    pub thread: *mut ThreadControlBlock,
    /// [`WakeHint::Sync`] when the caller's wait committed, so its `schedule()`
    /// follows before any return to user mode; [`WakeHint::None`] when the wait was
    /// over by then and the caller runs on.
    pub hint: WakeHint,
}

/// The hint of a call's wake, by what the commit of its caller's wait found.
const fn hint_after(commit: WaitCommit) -> WakeHint
{
    match commit
    {
        WaitCommit::Blocked => WakeHint::Sync,
        WaitCommit::RunsOn => WakeHint::None,
    }
}

/// What [`endpoint_call`] did with a call.
pub enum CallRendezvous
{
    /// A receiver was waiting: the call ended its wait and bound it, and owes it the
    /// wake, which follows the move of any caps.
    Bound(CallWake),
    /// No receiver was waiting: the call is queued on the send queue. With a wake,
    /// it ended the wait of a thread at the endpoint's wait set.
    Queued(Option<CallWake>),
    /// The endpoint has no receiver left ([`EndpointState::receivers`]): the
    /// call is refused, and nothing of the caller changed.
    NoReceiver,
}

/// Bind `server`, a receiver whose wait this call has ended, to `caller` for the
/// reply: remove a timed receive's sleep-list entry, begin the caller's wait,
/// publish the reply binding with the caller's turn, and commit the wait as
/// `parked_state`, until `deadline` when that is not zero. Returns the wake the
/// server is owed: with [`WakeHint::None`] the commit has taken the caller off the
/// server again ([`commit_wait`](crate::sched::commit_wait)). The message is copied
/// after, once any endpoint lock is released ([`copy_message`]).
///
/// The end of its wait made the server the call's alone: it is off every queue and
/// out of every slot, and the wake it is owed keeps it allocated. It may not yet
/// have committed that wait, when a call on another CPU found its record between
/// its publish and its commit: it then blocks for the wake all the same.
///
/// # Safety
/// `caller` is the running thread, its message staged in its `ipc_msg`, with
/// interrupts off, and has finished its last wait; `server` is a valid TCB whose
/// wait the call ended.
unsafe fn bind_server(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
    parked_state: IpcThreadState,
    deadline: u64,
) -> CallWake
{
    // SAFETY: the call ended server's wait, and has not woken it; no sleep-list
    // lock is held.
    unsafe { crate::ipc::cancel_timed_entry(server) };
    debug_assert!(
        // SAFETY: server is a valid TCB (contract).
        unsafe { (*server).magic == crate::sched::thread::TCB_MAGIC },
        "endpoint_call: server TCB magic corrupt — use-after-free?"
    );
    // The wait begins before the binding publishes, so whoever wins the binding
    // finds the word of this wait.
    // SAFETY: caller is the running thread, which waits for nothing (contract).
    unsafe { crate::sched::thread::begin_wait(caller, Named::ByServer) };
    // The receiver serves this call on the caller's turn, taken before the
    // binding publishes, so a claimant that wins the binding finds it.
    // SAFETY: server is this call's; caller is the running thread, with interrupts
    // masked.
    unsafe { crate::sched::turn::lend_and_take_turn(server, caller) };
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to an atomic field of server, the TCB whose wait this call ended"
    )]
    // SAFETY: server is a valid TCB, this call's (contract); the field is atomic.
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
    if deadline != 0
    {
        // SAFETY: caller has begun its wait; no scheduler or sleep-list lock is
        // held.
        unsafe { crate::ipc::arm_timed_park(caller, deadline) };
    }
    // SAFETY: caller is the running thread, and has begun the wait that this names.
    let commit = unsafe { crate::sched::commit_wait(caller, parked_state, server.cast::<u8>()) };
    CallWake {
        thread: server,
        hint: hint_after(commit),
    }
}

/// Attempt an IPC call on `ep` from `caller`, whose message is staged in its
/// own `ipc_msg`.
///
/// Returns [`CallRendezvous::Bound`] if a receiver was waiting: the message is
/// copied into the receiver's `ipc_msg` ([`copy_message`]), and the calling
/// thread waits as `parked_state` ([`bind_server`]). Returns
/// [`CallRendezvous::Queued`] if no receiver was waiting: the calling thread,
/// its message left in its `ipc_msg` for the receive that binds it, waits as
/// `BlockedOnSend` on the send queue. With either answer the caller makes the wake
/// it carries, if any ([`CallWake`]), goes to
/// `schedule()`, and then finishes the wait
/// ([`finish_wait`](crate::ipc::finish_wait)), which may be over by its commit.
/// Returns [`CallRendezvous::NoReceiver`], before touching the caller or
/// either queue, when no capability with the Receive right on the endpoint is
/// left.
///
/// A call from a CPU that queues no thread but its idle thread first takes
/// the receiver its parked-receiver table holds for the endpoint, without the
/// endpoint's lock. Any other call takes the lock, then the longest-waiting
/// queued receiver, else a receiver published in any CPU's slot, its own NUMA
/// node's CPUs first ([`claim_slot_receiver`]); with none,
/// it queues as a sender, publishes `send_nonempty`, and scans the slots
/// again, the rendezvous of core/kernel/docs/ipc-internals.md § Wait Queues. A
/// receiver whose wait is over is passed, a bounded number in each hold of the
/// lock (core/kernel/docs/wait-protocol.md).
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
/// must be the running thread's TCB, its message staged in its `ipc_msg` and its
/// last wait finished. Call with no scheduler lock and no `ep.lock` held.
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

    // Without ep.lock: a receiver parked on this CPU, taken from its slot.
    // Interrupts stay off from there to the bind's end, so the CPU stays this one.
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
            // SAFETY: caller is the running thread, interrupts are off, and this
            // call ended server's wait.
            let wake = unsafe { bind_server(server, caller, parked_state, deadline) };
            // SAFETY: the flags saved above, on this CPU.
            unsafe { crate::arch::current::cpu::restore_interrupts(irq) };
            // SAFETY: caller is the running thread, whose staged ipc_msg only
            // the server's reply writes, and the server, which its owed wake
            // keeps, cannot run before that; it is not the caller (a running
            // thread is in no slot).
            unsafe { copy_message(caller, server) };
            return CallRendezvous::Bound(wake);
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
    let mut receivers = Pass::new();
    // SAFETY: ep.lock is held, and no sleep-list lock.
    let past = unsafe {
        ep.recv
            .end_wait(&mut receivers, &ep.recv_round, &mut ep.round)
    };
    let mut server = match past
    {
        Past::Ended(server) => server,
        Past::Nobody | Past::More =>
        {
            // SAFETY: ep.lock is held, with interrupts off, and hints are the
            // endpoint's.
            unsafe { claim_slot_receiver(&ep.recv, hints) }
        }
    };
    let queued = server.is_null();
    if queued
    {
        // No server available: queue as a sender. A fair caller's turn goes
        // with its call (sched::turn), for the receive that binds it to take.
        // SAFETY: caller is the running thread, published only by the push
        // below; ep.lock is held with interrupts masked.
        unsafe { crate::sched::turn::lend_turn_out(caller) };
        // The message stays in caller.ipc_msg, which the queue's ep.lock owns from
        // the push below, for the receive that binds it.
        // SAFETY: caller is the running thread, on no wait queue; ep.lock held.
        unsafe { ep.header.waiters.push(caller, ep.round) };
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
        // SAFETY: caller is the running thread, with interrupts off under ep.lock,
        // and is on no queue; this call ended server's wait.
        let wake = unsafe { bind_server(server, caller, parked_state, deadline) };
        // SAFETY: paired with lock_raw above.
        unsafe { ep.header.lock.unlock_raw(saved) };
        // The message goes to the server after the lock: its ipc_msg is this
        // call's until the wake that the call owes it.
        // SAFETY: caller is the running thread, whose staged ipc_msg only the
        // server's reply writes, and the server, which its owed wake keeps, cannot
        // run before that; it is not the caller (a running thread is on no receive
        // queue and in no slot).
        unsafe { copy_message(caller, server) };
        return CallRendezvous::Bound(wake);
    }

    // The queue has linked the caller, but only holders of ep.lock read that, and
    // the timer finds it once it is listed below.
    // SAFETY: caller is the running thread, which waits for nothing (contract).
    unsafe { crate::sched::thread::begin_wait(caller, Named::InQueue) };
    if deadline != 0
    {
        // SAFETY: caller has begun its wait; no scheduler or sleep-list lock is
        // held.
        unsafe { crate::ipc::arm_timed_park(caller, deadline) };
    }
    // Notify a registered wait set of every call queued, not only the one
    // that made the send queue non-empty: each arrival wakes one of the
    // threads waiting on the set (core/kernel/docs/ipc-internals.md
    // § Readiness Notification). The wake comes after the commit, which decides
    // its hint, and after ep.lock.
    let mut set = SetPass::new();
    let told = if past == Past::More
    {
        Past::More
    }
    else
    {
        // SAFETY: ep.lock is held, and no lock ordered after it.
        unsafe { set.hold_unwoken(ep.link.get()) }
    };
    if told == Past::More
    {
        let call = QueuedCall {
            caller,
            parked_state,
            deadline,
            receivers: (past == Past::More).then_some(receivers),
            set,
        };
        // SAFETY: this queued the caller and began its wait in the hold with the
        // flags `saved`; the endpoint is the contract's.
        return unsafe { call.go_on(ep_slot, saved) };
    }
    let blocked_on = core::ptr::from_mut::<EndpointState>(ep).cast::<u8>();
    // SAFETY: caller is the running thread, and has begun the wait that this names.
    // With either answer it goes to schedule().
    let commit =
        unsafe { crate::sched::commit_wait(caller, IpcThreadState::BlockedOnSend, blocked_on) };
    // SAFETY: paired with lock_raw above.
    unsafe { ep.header.lock.unlock_raw(saved) };
    queued_telling(told, commit)
}

/// The answer of a call that is queued, whose arrival found `told` at the endpoint's
/// wait set and whose caller's wait `commit` committed.
fn queued_telling(told: Past, commit: WaitCommit) -> CallRendezvous
{
    CallRendezvous::Queued(match told
    {
        Past::Ended(thread) => Some(CallWake {
            thread,
            hint: hint_after(commit),
        }),
        Past::Nobody | Past::More => None,
    })
}

/// A call that has queued its caller and goes on past threads whose waits are over:
/// receivers in the receive queue, or threads that wait at the endpoint's wait set.
///
/// The caller stays linked and has begun its wait, but has not committed it: it runs
/// on, with interrupts taken between two holds of `ep.lock` and no switch, and
/// blocks at the end. A server that comes meanwhile takes the caller off as it takes
/// any (core/kernel/docs/wait-protocol.md § Waits That Are Over).
struct QueuedCall
{
    caller: *mut ThreadControlBlock,
    parked_state: IpcThreadState,
    deadline: u64,
    /// How far it has come with the receive queue, or `None` when no receiver there
    /// that came before it waits.
    receivers: Option<Pass>,
    set: SetPass,
}

impl QueuedCall
{
    /// Go on until each thread that was there first has been met, or the caller's
    /// wait is over or with a server, and commit the wait. A receiver found takes
    /// the call as if it had been found at once.
    ///
    /// # Safety
    /// As for [`endpoint_call`], but that `ep.lock` is held with the flags `saved`,
    /// and the caller has begun its wait at the endpoint in this hold, linked in the
    /// send queue. This releases the lock.
    #[cold]
    #[inline(never)]
    unsafe fn go_on(mut self, ep: *mut EndpointState, mut saved: u64) -> CallRendezvous
    {
        // SAFETY: ep is live (contract).
        let lock = unsafe { &(*ep).header.lock };
        // SAFETY: caller is the running thread's (contract).
        let wait = unsafe { &(*self.caller).wait };
        // SAFETY: caller is the running thread, and has begun the wait that this
        // names; no thread's lock is held.
        unsafe { crate::sched::name_wait(self.caller, IpcThreadState::BlockedOnSend, ep.cast()) };
        let told = loop
        {
            // SAFETY: ep.lock is held with these flags, and no other lock; the
            // caller's reference keeps the endpoint.
            saved = unsafe { pause(lock, saved) };
            // SAFETY: ep is live and its lock held.
            let state = unsafe { &mut *ep };
            // With no receiver left, the drain that follows that ends this wait.
            if !wait.is_queued() || !state.has_receiver()
            {
                break Past::Nobody;
            }
            if let Some(pass) = &mut self.receivers
            {
                // SAFETY: ep.lock is held, and no sleep-list lock.
                match unsafe {
                    state
                        .recv
                        .end_wait(pass, &state.recv_round, &mut state.round)
                }
                {
                    // SAFETY: the contract; this ended the wait of server, in the
                    // hold with the flags `saved`, in which the caller is queued.
                    Past::Ended(server) => return unsafe { self.meet(state, server, saved) },
                    Past::More => continue,
                    Past::Nobody => self.receivers = None,
                }
            }
            // SAFETY: ep.lock is held, and no lock ordered after it.
            let found = unsafe { self.set.hold_unwoken(state.link.get()) };
            if found != Past::More
            {
                break found;
            }
        };
        // SAFETY: caller is the running thread, whose wait this named. With either
        // answer it goes to schedule().
        let commit = unsafe { crate::sched::commit_named(self.caller) };
        // SAFETY: this is the flags of the last hold.
        unsafe { lock.unlock_raw(saved) };
        queued_telling(told, commit)
    }

    /// Give the call to `server`, whose wait it has ended: the caller leaves the
    /// send queue, and its wait there, for one at the server. When the timer has
    /// ended the first wait in this same hold, the call goes to the server all the
    /// same, and its deadline, which has passed, ends the second. When a change of
    /// the thread's fault handler has, its mark ends the second at the commit.
    ///
    /// # Safety
    /// As for [`Self::go_on`], with `state` the endpoint's.
    unsafe fn meet(
        self,
        state: &mut EndpointState,
        server: *mut ThreadControlBlock,
        saved: u64,
    ) -> CallRendezvous
    {
        let caller = self.caller;
        // SAFETY: caller is the running thread, queued under the held ep.lock.
        unsafe { state.header.waiters.take_back(caller) };
        // SAFETY: ep.lock is held.
        unsafe { state.refresh_send_ready() };
        // SAFETY: the flags of this hold (contract).
        unsafe { state.header.lock.unlock_raw(saved) };
        // SAFETY: the kernel runs at ring 0 / S-mode; restored below.
        let irq = unsafe { crate::arch::current::cpu::save_and_disable_interrupts() };
        // SAFETY: caller is the running thread, interrupts are masked, and no lock
        // is held. The result is of a wait that the call goes on without.
        let _ = unsafe { crate::ipc::finish_wait(caller) };
        // SAFETY: caller is the running thread, on no queue and with its wait
        // finished, interrupts are off, and this call ended server's wait.
        let wake = unsafe { bind_server(server, caller, self.parked_state, self.deadline) };
        // SAFETY: the flags saved above, on this CPU.
        unsafe { crate::arch::current::cpu::restore_interrupts(irq) };
        // SAFETY: as in endpoint_call.
        unsafe { copy_message(caller, server) };
        CallRendezvous::Bound(wake)
    }
}

/// Release the caller still bound to `server` by an earlier receive that was
/// never replied to.
///
/// The swap of `reply_tcb` to null takes the caller off, unless an event from
/// outside that ended its wait took it back first ([`take_caller_back`]). Every
/// other claim of the slot runs on this thread. The caller is then released as
/// [`release_displaced_caller`] describes.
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
        // SAFETY: server is the running thread; the swap claimed caller; no lock held.
        unsafe { release_unanswered(server, caller) };
    }
}

/// [`release_unreplied_caller`] when `server` had a caller.
///
/// # Safety
/// `server` is the running thread, which has just taken `caller` out of its
/// `reply_tcb`; no lock is held.
#[cold]
#[inline(never)]
unsafe fn release_unanswered(server: *mut ThreadControlBlock, caller: *mut ThreadControlBlock)
{
    // The unanswered caller gets its turn back.
    // SAFETY: server is the running thread, and took caller (contract).
    unsafe { crate::sched::turn::reclaim_turn(server, caller) };
    // SAFETY: as above; no lock held.
    unsafe { release_displaced_caller(server, caller) };
}

/// Release `caller`, which a swap of `server`'s `reply_tcb` just took off (at
/// receive entry, or by the rebind of the next caller); a null `caller` is no
/// binding. The caller's call fails with `Interrupted`, a fault-blocked caller is
/// killed (one blocked on its restartable syscall's user copy has that syscall fail
/// with `InvalidAddress`), or a caller blocked in an upcall delivery has the upcall
/// dropped and resumes; a timed call's sleep-list entry is removed; and the caller
/// is woken. A caller whose wait another event has ended is only let go
/// ([`end_call`]).
///
/// # Safety
/// `caller` is null, or the valid TCB of a binding of `server`, the running
/// thread, that the caller's swap claimed. Call with no scheduler or endpoint lock
/// held.
unsafe fn release_displaced_caller(server: *mut ThreadControlBlock, caller: *mut ThreadControlBlock)
{
    // SAFETY: a non-null caller is the one the swap took off server (contract).
    if caller.is_null() || !unsafe { end_call(server, caller) }
    {
        return;
    }
    // SAFETY: this ended the caller's wait, and the wake it is owed keeps it
    // allocated.
    unsafe { crate::sched::thread::leave_dropped(caller) };
    // SAFETY: as above.
    let target_cpu = unsafe { crate::sched::select_target_cpu(caller) };
    // SAFETY: as above, target_cpu came from select_target_cpu, and no scheduler
    // lock is held (contract).
    unsafe { crate::sched::enqueue_and_wake(caller, target_cpu) };
}

/// What a receive keeps of a sender it bound for its reply (`bind_next_sender`):
/// `cspace`, its `CSpace` identity, copied under `ep.lock` as its message is copied
/// into the receiver's `ipc_msg`. It carries no pointer to the sender: from the bind
/// on, an event from outside can end the sender's wait and take it back, and it can
/// exit and be freed. The capability transfer resolves the source `CSpace` from
/// `cspace`.
pub struct BoundSender
{
    pub cspace: crate::cap::CSpaceIdentity,
}

/// What one hold of `ep.lock` found a receive.
enum Sought
{
    /// It bound this sender. The second is the binding that the rebind's swap
    /// displaced (null when the slot was empty), which the receive MUST release with
    /// [`release_displaced_caller`] once it has dropped `ep.lock`.
    Bound(BoundSender, *mut ThreadControlBlock),
    /// No sender that was there when the receive came waits.
    Nobody,
    /// It met as many senders whose waits are over as one hold may, and there are
    /// more to look at.
    More,
}

/// Take the first sender on `ep` that waits, and was there when the receive of
/// `pass` came, off the send queue and bind it to `server` for the reply, under
/// `ep.lock`, which the caller holds, copying its message into `server`'s
/// `ipc_msg`. The senders before it whose wait is over are taken off, but for those
/// that somebody else is about to take off; one hold looks at [`PAST_PER_HOLD`] of
/// them. When none is bound, `server`'s binding is unchanged and its `ipc_msg` holds
/// no word of a skipped sender's message.
///
/// The sender's wait goes on, from the queue to the server, in one hold of its own
/// lock ([`bind_queued_caller`](crate::sched::bind_queued_caller)), so whoever ends
/// it finds the one or the other. A timed call keeps its sleep-list entry: the
/// timeout bounds its wait for the reply too.
///
/// # Safety
/// `server` must be the running thread's valid TCB, whose `ipc_msg` no other thread
/// writes in this hold, and `ep.lock` held.
unsafe fn bind_next_sender(
    ep: &mut EndpointState,
    server: *mut ThreadControlBlock,
    pass: &mut Pass,
) -> Sought
{
    // SAFETY: ep.lock is held.
    let mut at = unsafe { ep.header.waiters.head() };
    if at.is_null()
    {
        return Sought::Nobody;
    }
    let mut sought = Sought::Nobody;
    let mut met = 0;
    while !at.is_null()
    {
        let caller = at;
        // SAFETY: caller is on the send queue, whose lock is held.
        if pass.leaves(unsafe { (*caller).wait_round }, ep.round)
        {
            break;
        }
        if met == PAST_PER_HOLD
        {
            pass.goes_on(&mut ep.round);
            sought = Sought::More;
            break;
        }
        met = met.saturating_add(1);
        // SAFETY: caller is on the send queue, whose lock is held.
        at = unsafe { ep.header.waiters.after(caller) };
        // The message and the CSpace identity are copied before the bind: from
        // then on an event from outside can end the wait, and the caller can go on
        // and exit while the receive's capability transfer is still to run.
        // SAFETY: caller is queued under the held ep.lock, and writes its ipc_msg
        // only once it is off the queue; server is the running thread, which owns
        // its own and is on no send queue, so it is not caller.
        unsafe { copy_message(caller, server) };
        // SAFETY: a queue links only live TCBs, and ep.lock is held.
        let cspace = unsafe { crate::cap::CSpaceIdentity::of_thread(caller) };
        // A fault sender (kernel-synthesized delivery) parks as BlockedOnFault
        // so its reply and its cancellation take the fault outcomes
        // (docs/fault-handling.md § Delivery, Resume, and Kill, § Kernel
        // Copies, § Asynchronous Upcalls); a normal call sender parks as
        // BlockedOnReply.
        // SAFETY: as above; a delivery holds the flag for all of its wait.
        let parked = if unsafe { (*caller).in_fault_delivery }
        {
            IpcThreadState::BlockedOnFault
        }
        else
        {
            IpcThreadState::BlockedOnReply
        };
        // SAFETY: the send queue links caller, and its lock is held; server is the
        // running thread, and no thread's lock is held.
        let bound = unsafe {
            crate::sched::bind_queued_caller(&mut ep.header.waiters, caller, parked, server)
        };
        if let Some(displaced) = bound
        {
            sought = Sought::Bound(BoundSender { cspace }, displaced);
            break;
        }
        // The caller's wait is over. Its message leaves the receiver, whose resume
        // could otherwise publish it on a fail-open path.
        // SAFETY: server is the running thread, which owns its ipc_msg.
        unsafe { (*server).ipc_msg.begin(0, 0) };
        // SAFETY: caller is on the send queue, whose lock is held.
        unsafe { ep.header.waiters.pass_over(caller) };
    }
    // Republish the send-queue level, which a wait on the endpoint's wait set and
    // a receive about to park read with no lock.
    // SAFETY: ep.lock held.
    unsafe { ep.refresh_send_ready() };
    sought
}

/// Why a receive bound no sender.
pub enum RecvMiss
{
    /// No sender was waiting. From [`endpoint_recv`], the server waits: it blocks
    /// at its `schedule()`.
    NoSender,
    /// No sender was waiting, and the wait [`endpoint_recv`] began was over at its
    /// commit: the server runs on past its `schedule()`.
    WaitOver,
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

impl RecvMiss
{
    /// The miss of a receive that waits, whose commit answered `commit`.
    const fn of_wait(commit: WaitCommit) -> Self
    {
        match commit
        {
            WaitCommit::Blocked => Self::NoSender,
            WaitCommit::RunsOn => Self::WaitOver,
        }
    }
}

/// Attempt to receive on `ep` as `server`.
///
/// First releases a caller still bound from an earlier unreplied receive
/// (`release_unreplied_caller`). Returns `Ok(bound)` if a sender was waiting
/// (server continues running with the sender's message in its `ipc_msg`;
/// sender remains blocked on reply, and [`BoundSender`] holds what the
/// receive keeps of it).
/// Returns [`RecvMiss::NoSender`] if no sender was available and the server is
/// `BlockedOnRecv`, published in its CPU's parked-receiver slot or on the receive
/// queue, and [`RecvMiss::WaitOver`] if none was and that wait was over when it
/// came to block. After either it goes to `schedule()` and finishes the wait
/// ([`finish_wait`](crate::ipc::finish_wait)).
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
/// `send_nonempty`, the receive rights and `cap` again (`SeqCst`), and takes the
/// slot back if any changed (core/kernel/docs/ipc-internals.md § Wait Queues).
/// Then, as when it found a caller queued or its CPU's slot for the endpoint
/// already holding a receiver, it takes `ep.lock` and binds the longest-waiting
/// caller or joins the receive queue. Past callers whose wait is over it goes in
/// holds of at most [`PAST_PER_HOLD`](super::pass::PAST_PER_HOLD) of them, queued
/// as a receiver meanwhile (`receive_past`).
///
/// `deadline` is the tick at which a timed receive's park expires, or `0` for
/// an untimed one.
///
/// # Safety
/// `ep` must be a live endpoint's `EndpointObject::state` pointer, whose
/// provenance covers the slot hints after the state ([`hints`]), and the
/// caller holds a reference to it. `cap` is the capability with the Receive
/// right on it that the caller resolved. `server` must be the running thread's
/// TCB, its last wait finished. Call with no scheduler lock and no `ep.lock` held.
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

    let mut callers = Pass::new();
    // SAFETY: server is the running thread, which no queue links yet; ep.lock held.
    let sought = unsafe { bind_next_sender(ep, server, &mut callers) };
    if let Sought::Bound(bound, displaced) = sought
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
    // SAFETY: server is the running thread, which waits for nothing (contract, and
    // park_in_slot took its wait back).
    unsafe { crate::sched::thread::begin_wait(server, Named::InQueue) };
    // SAFETY: server is on no wait queue and in no live slot; ep.lock is held.
    unsafe { ep.recv.push(server, ep.recv_round, ep.round) };
    if deadline != 0
    {
        // SAFETY: server has begun its wait; no scheduler or sleep-list lock is
        // held.
        unsafe { crate::ipc::arm_timed_park(server, deadline) };
    }
    if matches!(sought, Sought::More)
    {
        // SAFETY: this queued the server and began its wait in the hold with the
        // flags `saved`; the endpoint is the contract's.
        return unsafe { receive_past(ep_slot, server, callers, saved) };
    }
    let blocked_on = core::ptr::from_mut::<EndpointState>(ep).cast::<u8>();
    // SAFETY: server is the running thread, and has begun the wait that this names.
    let commit =
        unsafe { crate::sched::commit_wait(server, IpcThreadState::BlockedOnRecv, blocked_on) };
    // SAFETY: paired with lock_raw above.
    unsafe { ep.header.lock.unlock_raw(saved) };
    Err(RecvMiss::of_wait(commit))
}

/// Go on with a receive that has queued `server` and has more callers to look at
/// whose waits are over: until each that was there first has been met, or the
/// server's wait is over or its receive has been cut, and then commit the wait. A
/// caller found is received as if it had been found at once. The server stays linked
/// and runs on, as a call's caller does ([`QueuedCall`]).
///
/// # Safety
/// As for [`endpoint_recv`], but that `ep.lock` is held with the flags `saved`, and
/// the server has begun its wait at the endpoint in this hold, linked in the receive
/// queue. This releases the lock.
#[cold]
#[inline(never)]
unsafe fn receive_past(
    ep: *mut EndpointState,
    server: *mut ThreadControlBlock,
    mut callers: Pass,
    mut saved: u64,
) -> Result<BoundSender, RecvMiss>
{
    // SAFETY: ep is live (contract).
    let lock = unsafe { &(*ep).header.lock };
    // SAFETY: server is the running thread's (contract).
    let wait = unsafe { &(*server).wait };
    // SAFETY: server is the running thread, and has begun the wait that this names;
    // no thread's lock is held.
    unsafe { crate::sched::name_wait(server, IpcThreadState::BlockedOnRecv, ep.cast()) };
    loop
    {
        // SAFETY: ep.lock is held with these flags, and no other lock; the server's
        // reference keeps the endpoint.
        saved = unsafe { pause(lock, saved) };
        // SAFETY: ep is live and its lock held.
        let state = unsafe { &mut *ep };
        // SAFETY: server is valid, and its round is written under the held lock.
        let joined = unsafe { (*server).recv_round };
        // A receive that a cut has ended takes no call, and whoever made the cut, or
        // the drain that follows the end of the last capability, ends this wait.
        if !wait.is_queued() || !state.has_receiver() || round_before(joined, state.recv_round)
        {
            break;
        }
        // SAFETY: server is the running thread, and waits in the receive queue, so
        // only a holder of ep.lock gives it a message; ep.lock is held.
        match unsafe { bind_next_sender(state, server, &mut callers) }
        {
            Sought::Bound(bound, displaced) =>
            {
                debug_assert!(
                    displaced.is_null(),
                    "receive_past: server already held a reply binding"
                );
                // SAFETY: server is the running thread, queued under the held lock.
                unsafe { state.recv.take_back(server) };
                // SAFETY: the flags of the last hold.
                unsafe { lock.unlock_raw(saved) };
                // SAFETY: server is the running thread, in a syscall, whose
                // interrupts are masked, and no lock is held. The result is of a
                // wait that the receive goes on without.
                let _ = unsafe { crate::ipc::finish_wait(server) };
                return Ok(bound);
            }
            Sought::Nobody => break,
            Sought::More =>
            {}
        }
    }
    // SAFETY: server is the running thread, whose wait this named.
    let commit = unsafe { crate::sched::commit_named(server) };
    // SAFETY: the flags of the last hold.
    unsafe { lock.unlock_raw(saved) };
    Err(RecvMiss::of_wait(commit))
}

/// The lock-free park of [`endpoint_recv`]: publish `server` in this CPU's
/// slot for the endpoint, evicting the slot's older receiver of another
/// endpoint to that endpoint's receive queue when the table is full, read
/// `send_nonempty`, the receive rights and the receive's own capability `cap`
/// again, and commit the wait. Returns the receive's outcome, or `None` when
/// the receive takes the locked path: this CPU's slot for the endpoint holds a
/// receiver already, or the reads after the publish found a caller queued, no
/// receive right left, or `cap` gone from its slot or its receives ended by a
/// call that carries it ([`NamedCap::receivable`]).
///
/// The server's record is tentative until those reads pass, so no call takes a
/// receive that its capability no longer covers; then a call on another CPU or a
/// drain can end the receive before its wait commits, and the commit blocks for
/// the wake that is to come. A timed receive's deadline is stored before the
/// publish, so whoever takes the record clears it, and the sleep-list add that
/// follows the settle then lists nothing.
///
/// # Safety
/// `ep` is a live endpoint's state pointer with provenance over its retype
/// slot, kept live by the caller's reference; `hints` are its slot hints;
/// `server` is the running thread, which waits for nothing; interrupts are off.
unsafe fn park_in_slot(
    ep: *mut EndpointState,
    hints: &[crate::sync::atomic::AtomicU8],
    cap: NamedCap<'_>,
    server: *mut ThreadControlBlock,
    deadline: u64,
) -> Option<RecvMiss>
{
    use core::sync::atomic::Ordering::SeqCst;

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
    // SAFETY: server is the running thread, which waits for nothing (contract).
    unsafe { crate::sched::thread::begin_wait(server, Named::InQueue) };
    if deadline != 0
    {
        // The deadline goes before the publish, which carries it to whoever takes
        // the record.
        // SAFETY: server is this CPU's running thread, in no sleep list.
        unsafe { crate::sched::arm_sleep_deadline(server, deadline) };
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
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "both accesses are to atomic fields of server, the running thread's valid TCB"
        )]
        // SAFETY: server is the running thread, and no claim took its tentative
        // record, so nothing names it.
        unsafe {
            (*server)
                .sleep_deadline
                .store(0, core::sync::atomic::Ordering::Relaxed);
            (*server).wait.disarm();
        }
        return None;
    }
    if deadline != 0
    {
        // SAFETY: server is the running thread's own live TCB; a sleep-list lock
        // is a leaf.
        let _ = unsafe { crate::sched::sleep_list_add(server) };
    }
    // SAFETY: server is the running thread, and has begun the wait that this names.
    let commit = unsafe {
        crate::sched::commit_wait(server, IpcThreadState::BlockedOnRecv, ep.cast::<u8>())
    };
    Some(RecvMiss::of_wait(commit))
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
    let cut = unsafe { (*ep).recv_round };
    // SAFETY: as above.
    let round = unsafe { (*ep).round };
    // SAFETY: this CPU put the record in transit, and holds the endpoint's
    // lock.
    let _ = unsafe { recv.link_evicted(table, index, stamp, evicted, send, (cut, round)) };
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
    let mut saved = unsafe { ep.header.lock.lock_raw() };
    let mut callers = Pass::new();
    let bound = loop
    {
        if let Some(gone) = receive_refused(ep, cap)
        {
            break Err(gone);
        }
        // SAFETY: server is the running thread, which no queue links; ep.lock held.
        match unsafe { bind_next_sender(ep, server, &mut callers) }
        {
            Sought::Bound(bound, displaced) => break Ok((bound, displaced)),
            Sought::Nobody => break Err(RecvMiss::NoSender),
            // SAFETY: ep.lock is held with the flags `saved`, and no other lock; the
            // caller's reference keeps the endpoint.
            Sought::More => saved = unsafe { pause(&ep.header.lock, saved) },
        }
    };
    // SAFETY: paired with lock_raw above.
    unsafe { ep.header.lock.unlock_raw(saved) };
    let (bound, displaced) = bound?;
    // SAFETY: the rebind's swap claimed `displaced`; no lock held.
    unsafe { release_displaced_caller(server, displaced) };
    Ok(bound)
}

/// Take the caller bound in `server.reply_tcb` for a reply, and end its wait.
///
/// Claims the reply binding (CAS `server.reply_tcb` from the bound caller to
/// null), ends the caller's wait by its word ([`end_call`]), and returns the
/// caller. The syscall layer then owes it the reply: it MUST stage it (or the
/// `IPC_REPLY_TRANSFER_FAILED` sentinel) in the caller's `ipc_msg`, leave the
/// result (`Reply`, or `fault_outcome` for a `BlockedOnFault` caller), and then
/// wake it with `enqueue_and_wake`. Returns `None` if no binding exists or
/// another event has ended the caller's wait.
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
    // An event from outside takes the caller back by the same exchange of the slot
    // (`take_caller_back`), and may then free it, so nothing of the caller is read
    // before this wins.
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
        return None;
    }
    // SAFETY: the exchange took caller off server, the running thread; no lock is
    // held (contract).
    unsafe { end_call(server, caller) }.then_some(caller)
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
/// most one a CPU, are taken and woken; the queued ones are ended all at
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
    // publish and takes its record back (recv_park § Ordering).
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
    // SAFETY: contract; next_cut returns a receiver whose wait it ended.
    unsafe { wake_claimed(ep, claim) };
}

/// Wake receivers whose receives a cut ended ([`cut_receives`]) and that no other
/// thread has woken, in one hold of `ep.lock`; returns whether one is left. It looks
/// at `room` of them at most, those whose waits are over already included, and lowers
/// `room` by their number. `room` is [`super::DRAIN_BATCH_WAITERS`] at most, and at 0
/// it looks at one still when that one has waited through very many cuts
/// ([`RecvQueue::take_ended`]).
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
    let result = state.end_of_receives();
    let wake = |tcb| {
        // SAFETY: the queue gave tcb with its wait ended, under the held lock, and
        // it is not yet woken.
        unsafe { wake_with(tcb, result) };
    };
    // SAFETY: ep.lock is held, and no sleep-list lock.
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

/// Leave `tcb`, a receiver whose wait was ended with its receive, `result`, and wake
/// it; a timed wait's sleep-list entry goes with it.
///
/// # Safety
/// As for [`wake_drained`], but that no result is left yet.
#[cfg(not(test))]
unsafe fn wake_with(tcb: *mut ThreadControlBlock, result: WaitResult)
{
    // SAFETY: the caller ended the wait of tcb, a valid TCB (contract).
    unsafe { crate::sched::thread::leave_result(tcb, result) };
    // SAFETY: as above, its result left; the lock is held.
    unsafe { wake_drained(tcb) };
}

/// Wake each receiver whose wait `claim` ends under `ep.lock`, until it ends none:
/// its result is `Interrupted`, or `NoReceiver` once no Receive capability on `ep`
/// is left, as a receive that begins then fails, and a timed wait's sleep-list
/// entry goes with it.
///
/// The lock is held for [`super::DRAIN_BATCH_WAITERS`] receivers at a time
/// ([`super::drain_in_batches`]). No transit is waited for, since nothing is freed
/// after it: the endpoint's dealloc does ([`release_waiters`]).
///
/// # Safety
/// As for [`cut_receives`]; `claim` returns a receiver whose wait it ended under
/// the lock, or null once it has no more.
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
        // SAFETY: the claim just ended the wait of tcb, a valid TCB (contract), and
        // ep.lock is held.
        unsafe { wake_with(tcb, state.end_of_receives()) };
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

/// Wake `tcb`, a waiter whose wait a drain ended: remove a timed wait's sleep-list
/// entry first.
///
/// # Safety
/// `tcb` is a valid TCB whose wait the caller ended under `ep.lock`, which it
/// holds, and has not woken, its result left; no scheduler or sleep-list lock is
/// held.
unsafe fn wake_drained(tcb: *mut ThreadControlBlock)
{
    // SAFETY: the caller ended the wait of tcb, not yet woken; no sleep-list lock
    // is held.
    unsafe { crate::ipc::cancel_timed_entry(tcb) };
    // SAFETY: tcb is a valid, initialised TCB, which its owed wake keeps.
    let target_cpu = unsafe { crate::sched::select_target_cpu(tcb) };
    // SAFETY: as above; target_cpu came from select_target_cpu.
    unsafe { crate::sched::enqueue_and_wake(tcb, target_cpu) };
}

/// Whether `ep`, which has no receiver left, has a waiter: read under
/// `ep.lock`, after which none joins ([`release_waiters`]). One that another CPU
/// takes off meanwhile, or whose wait is over, may be counted.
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
/// again: each queued caller with the result
/// [`NoReceiver`](crate::sched::thread::WaitResult::NoReceiver) (a queued fault
/// delivery with `FAULT_OUTCOME_NO_RECEIVER`, so the fault is unhandled), and each
/// parked receiver the same way; a timed wait's sleep-list entry goes with it, and
/// `send_nonempty` is republished. A thread whose wait is over is only taken off,
/// and one that is leaving is waited for. The senders go first, then the
/// receivers published in the CPUs' parked-receiver slots, live or in transit
/// ([`RecvQueue::claim_parked`]), until a scan of the tables finds none, then the
/// queued receivers in their order. Once it holds no lock, the drain waits for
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
/// Each waiter's wait is ended, and the waiter woken, in one hold of the lock, as
/// core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 5 allows. The drain
/// holds the lock for [`super::DRAIN_BATCH_WAITERS`] waiters at a time
/// ([`release_waiters_batch`]) and opens an interrupt window between batches: the
/// waiters it has not reached stay queued meanwhile, so another event can end their
/// wait as at any time, and no thread joins either queue, since a call or a receive
/// reads [`EndpointState::receivers`] under the lock and that count's zero is final.
/// A receiver that publishes in its slot after the drain's scan reads that zero after
/// its publish and takes its record back (core/kernel/docs/ipc-internals.md § Wait
/// Queues). Two drains of one endpoint (two releases that each read zero) take turns
/// at the queues, and one of them ends each wait.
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
/// one hold of `ep.lock`; returns whether one may be left. That can be so with
/// nobody waiting: a thread whose wait another event ended may be about to leave,
/// and takes itself off under the lock, so the caller takes interrupts and comes
/// again. The batch that leaves none waits out the transits.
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
    // SAFETY: ep is live and ep.lock is held.
    let state = unsafe { &mut *ep };
    // A queued fault sender (its handler never received) is killed when woken (its
    // copy fault fails the syscall, its upcall is dropped), and a call or a receive
    // returns the error instead of reading the deposit.
    let release = |tcb| {
        // SAFETY: the queue or the slot gave tcb with its wait ended, under ep.lock.
        unsafe { crate::sched::thread::leave_no_receiver(tcb) };
        // SAFETY: as above, its result left and the lock held; it is not yet woken.
        unsafe { wake_drained(tcb) };
    };
    let most = super::DRAIN_BATCH_WAITERS;
    // SAFETY: ep.lock is held, and no sleep-list lock.
    let mut met = unsafe { state.header.waiters.end_waits(most, |_| true, release) };
    // SAFETY: ep.lock is held.
    unsafe { state.refresh_send_ready() };
    // The receivers parked in the CPUs' tables go before the queued ones: while a
    // CPU's first receiver of the endpoint stays in its slot, the receivers that
    // queued behind it from that CPU follow it.
    while met < most
    {
        // SAFETY: ep.lock is held; hints are the endpoint's.
        let tcb = unsafe {
            state
                .recv
                .claim_parked(hints, boot_cpu_count(), recv_parked_of)
        };
        if tcb.is_null()
        {
            break;
        }
        release(tcb);
        met = met.saturating_add(1);
    }
    // SAFETY: ep.lock is held, and no sleep-list lock.
    unsafe { state.recv.end_all(most.saturating_sub(met), release) };
    // SAFETY: ep is live and ep.lock is held.
    let left = unsafe { has_waiter_locked(ep) };
    // SAFETY: `saved` is this hold's flags.
    unsafe { lock.unlock_raw(saved) };
    if !left
    {
        // No lock is held.
        RecvQueue::wait_transits(hints, boot_cpu_count(), recv_parked_of);
    }
    left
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
