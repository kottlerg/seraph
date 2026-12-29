// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/suspend.rs

//! Threads suspended by an asynchronous upcall, as a debugger stops them
//! (`docs/fault-handling.md` § Asynchronous Upcalls).
//!
//! A thread's upcall class is bound to an endpoint of svctest's, and the
//! thread is posted an upcall that may be delivered at any instruction. A
//! syscall it is blocked in returns `Interrupted`, unless it is a call, which
//! the upcall waits for, as it waits for a fault in delivery. The delivery then
//! suspends the thread until a handler answers. While it is queued on the
//! endpoint, the thread's registers read ([`Suspended::await_delivered`]); once
//! svctest received it, they can be written too ([`Suspender::redirect`]).
//!
//! What a failure needs can be what a phase holds: logd, or the driver of the
//! disk. The failure hooks therefore let every held thread run on before they
//! log or write anything ([`release_all`]).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ipc::bootstrap::thread_cap_death;
use ipc::{IpcMessage, procmgr_labels};
use syscall_abi::{
    CAP_INFO_THREAD_UPCALL, FAULT_CLASS_UPCALL, FAULT_KIND_UPCALL, FAULT_LABEL, FAULT_REPLY_RESUME,
    SyscallError, THREAD_REGS_FAULT, THREAD_UPCALL_IN_CALL, THREAD_UPCALL_PENDING,
    UPCALL_ANY_INSTRUCTION,
};

use crate::arch::current::{IP_OFFSET, REGS_SIZE};

/// How long svctest waits, at most, for a posted upcall's delivery.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a thread reads as held at a fault with its upcall still pending
/// before [`Suspended::new`] takes it for one held behind an earlier upcall.
/// Most faults of a thread's own resolve sooner; one that does not costs
/// another try.
const BEHIND_FOR: Duration = Duration::from_millis(100);

/// The badge svctest's upcall bindings carry: procmgr's debugger binding kind
/// over identity 2, as procmgr requires of a debugger's binding.
const DEBUGGER_BADGE: u64 = ipc::badge::Badge::with_identity_bits(
    procmgr_labels::DEBUGGER_BINDING,
    ipc::badge::Rights::NONE,
    2,
)
.raw();

/// An address in the first page, which no process maps.
const UNMAPPED_IP: u64 = 0;

/// The registers of a thread, as `SYS_THREAD_READ_REGS` reads them.
pub type Regs = [u8; REGS_SIZE];

/// How many [`Suspender`]s can live at once.
const SUSPENDERS_MAX: usize = 8;

/// The endpoint of each living [`Suspender`], 0 for a free place.
static ENDPOINTS: [AtomicU64; SUSPENDERS_MAX] = [const { AtomicU64::new(0) }; SUSPENDERS_MAX];

/// Put `to` in the first place of [`ENDPOINTS`] that holds `from`; `false` when
/// none does.
fn replace(from: u64, to: u64) -> bool
{
    ENDPOINTS.iter().any(|place| {
        place
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    })
}

/// Let every thread held in a delivery queued on a [`Suspender`]'s endpoint run
/// on, and every upcall still pending come to nothing, by deleting the
/// endpoints. For a run that has failed: a phase that goes on holds nothing
/// afterwards. Allocates nothing and does not wait.
pub fn release_all()
{
    for place in &ENDPOINTS
    {
        let endpoint = place.swap(0, Ordering::AcqRel);
        if endpoint != 0
        {
            let _ = syscall::cap_delete(endpoint);
        }
    }
}

/// An endpoint the upcalls of threads are delivered to. Dropping it deletes
/// the endpoint, which ends each delivery queued on it, and the thread of each
/// runs on at its registers.
pub struct Suspender
{
    /// 0 once it is released.
    endpoint: u64,
    send: u64,
}

impl Suspender
{
    /// Create the endpoint. `what` names the phase in a failure.
    pub fn new(what: &str) -> Self
    {
        let endpoint = std::os::seraph::create_endpoint()
            .unwrap_or_else(|| panic!("{what}: creating an upcall endpoint"));
        assert!(
            replace(0, endpoint),
            "{what}: more than {SUSPENDERS_MAX} suspenders live"
        );
        let send = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, DEBUGGER_BADGE)
            .unwrap_or_else(|e| panic!("{what}: an upcall SEND ({e})"));
        Self { endpoint, send }
    }

    /// Delete the endpoint, unless a failure did first ([`release_all`]). The
    /// upcall of each delivery queued on it is dropped. The endpoint is then
    /// forgotten: another one can take its capability slot.
    fn release(&mut self)
    {
        let endpoint = std::mem::take(&mut self.endpoint);
        if endpoint != 0 && replace(endpoint, 0)
        {
            let _ = syscall::cap_delete(endpoint);
        }
    }

    /// Bind `thread`'s upcall class to the endpoint. A delivery of an upcall
    /// of the thread's in progress is queued on it, its registers as they are.
    pub fn bind(&self, thread: u64, what: &str)
    {
        syscall::thread_set_fault_handler(thread, self.send, FAULT_CLASS_UPCALL)
            .unwrap_or_else(|e| panic!("{what}: binding a thread's upcall class ({e})"));
    }

    /// Post `thread` the upcall that suspends it, delivered to this endpoint.
    fn post(&self, thread: u64, what: &str)
    {
        self.try_post(thread)
            .unwrap_or_else(|e| panic!("{what}: posting a thread an upcall ({e})"));
    }

    /// [`Self::post`], or the error of a thread that takes no upcall.
    fn try_post(&self, thread: u64) -> Result<(), i64>
    {
        syscall::thread_set_fault_handler(thread, self.send, FAULT_CLASS_UPCALL)?;
        syscall::thread_post_upcall(thread, 0, UPCALL_ANY_INSTRUCTION)
    }

    /// Suspend `thread` and write to it the registers `edit` makes of its
    /// own, which it resumes at once answered ([`Self::resume`]). This thread
    /// receives the delivery, so any fault it received and did not answer
    /// ends, and so does this delivery when it receives again. Allocates
    /// nothing until it fails.
    ///
    /// The thread is another process's, so the registers it resumes at touch
    /// none of svctest's memory.
    pub fn redirect(&self, thread: u64, what: &str, edit: impl FnOnce(&mut Regs))
    {
        self.post(thread, what);
        let timeout = u64::try_from(DELIVERY_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg =
            unsafe { ipc::ipc_recv_timeout(self.endpoint, ipc_buf, timeout) }.unwrap_or_else(|e| {
                panic!("{what}: no upcall delivered within {DELIVERY_TIMEOUT:?} ({e})")
            });
        assert!(
            msg.label == FAULT_LABEL && msg.word(0) == FAULT_KIND_UPCALL,
            "{what}: a message other than the upcall ({:#x}, kind {})",
            msg.label,
            msg.word(0)
        );
        let mut regs = [0u8; REGS_SIZE];
        syscall::thread_read_regs(thread, 0, &mut regs)
            .unwrap_or_else(|e| panic!("{what}: reading a suspended thread's registers ({e})"));
        edit(&mut regs);
        // SAFETY: the thread is bound to another process's address space, so
        // what it runs from these registers touches none of svctest's memory.
        unsafe { syscall::thread_write_regs(thread, &regs) }
            .unwrap_or_else(|e| panic!("{what}: writing a suspended thread's registers ({e})"));
    }

    /// Answer the delivery [`Self::redirect`] received, so `thread` runs on at
    /// its registers, and unbind its upcall class.
    #[expect(
        clippy::unused_self,
        reason = "the answer is to the delivery received on this suspender's endpoint"
    )]
    pub fn resume(&self, thread: u64, what: &str)
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ipc_buf) }
            .unwrap_or_else(|e| panic!("{what}: resuming a suspended thread ({e})"));
        unbind(thread);
    }

    /// Send `thread`, the main thread of another process, to an instruction
    /// pointer no process maps, so it takes a fault no handler resolves, which
    /// ends its process. Receives as [`Self::redirect`] says, and allocates
    /// nothing until it fails.
    pub fn fault(&self, thread: u64, what: &str)
    {
        self.redirect(thread, what, |regs| {
            set_word(regs, IP_OFFSET, UNMAPPED_IP, what);
        });
        self.resume(thread, what);
    }
}

impl Drop for Suspender
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.send);
        self.release();
    }
}

/// Clear `thread`'s upcall binding. An upcall in delivery or pending is dropped
/// when the thread next comes to deliver it, unless it is bound again before
/// that, and the thread runs on. A thread that ended since has none.
fn unbind(thread: u64)
{
    let _ = syscall::thread_set_fault_handler(thread, 0, FAULT_CLASS_UPCALL);
}

/// Write `value` at `offset` of `regs`.
pub fn set_word(regs: &mut Regs, offset: usize, value: u64, what: &str)
{
    regs.get_mut(offset..offset.saturating_add(8))
        .unwrap_or_else(|| panic!("{what}: offset {offset} within the registers"))
        .copy_from_slice(&value.to_ne_bytes());
}

/// Threads that run no instruction until this is dropped, each suspended in an
/// upcall's delivery that no thread received, so this thread stays free to
/// receive. Dropping it deletes the endpoint before it clears the bindings:
/// the deletion drops the upcall of each queued delivery, while a cleared
/// binding cancels a delivery that is made again under the binding the thread
/// has when it next runs, which can be the next holder's
/// (`docs/fault-handling.md` § Asynchronous Upcalls). A thread that waited in
/// a blocking syscall other than a call returns from it, `Interrupted`, when
/// it runs on. One in a call stays in it, its upcall pending, until the call
/// returns, and is suspended there; a call to a thread that is itself
/// suspended returns only once this is dropped. A thread that ended, before or
/// after its upcall was posted, counts as one of them: a service can have
/// threads that come and go.
pub struct Suspended
{
    threads: Vec<u64>,
    suspender: Suspender,
}

impl Suspended
{
    /// Suspend `threads`, whose caps the caller keeps. `what` names the phase
    /// and the process in a failure.
    ///
    /// The bind and the post are two steps. An upcall an earlier holder posted
    /// that is delivered between them, or was in delivery before them, holds
    /// the thread with the new upcall pending behind it. Every thread is then
    /// let go, which drops that delivery, and held again.
    pub fn new(threads: &[u64], what: &str) -> Self
    {
        let start = Instant::now();
        loop
        {
            let suspended = Self::posted(threads, what);
            if threads.iter().all(|&thread| await_suspended(thread, what))
            {
                return suspended;
            }
            assert!(
                start.elapsed() < DELIVERY_TIMEOUT,
                "{what}: a thread stayed at a fault, its upcall pending, for {DELIVERY_TIMEOUT:?}"
            );
        }
    }

    /// `threads`, each posted the upcall that suspends it.
    fn posted(threads: &[u64], what: &str) -> Self
    {
        let suspended = Self {
            threads: threads.to_vec(),
            suspender: Suspender::new(what),
        };
        for &thread in threads
        {
            if let Err(e) = suspended.suspender.try_post(thread)
            {
                // An upcall an earlier holder posted, which the thread's call
                // has kept pending since, suspends it as well: it is delivered
                // through the binding just made.
                assert!(
                    e == SyscallError::QueueFull as i64 || thread_cap_death(thread).is_some(),
                    "{what}: posting a thread an upcall ({e})"
                );
            }
        }
        suspended
    }

    /// Wait until each of the threads is in its upcall's delivery, where its
    /// registers read as those of a thread at a fault. One in a call gets there
    /// at the call's return, so its server must be able to answer. A thread that
    /// ended never does.
    pub fn await_delivered(&self, what: &str)
    {
        for &thread in &self.threads
        {
            let start = Instant::now();
            while !is_delivered(thread)
            {
                assert!(
                    start.elapsed() < DELIVERY_TIMEOUT,
                    "{what}: a thread's upcall was not delivered within {DELIVERY_TIMEOUT:?}"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }
}

impl Drop for Suspended
{
    fn drop(&mut self)
    {
        self.suspender.release();
        for &thread in &self.threads
        {
            unbind(thread);
        }
    }
}

/// Whether `thread`, posted an upcall, is in its delivery: the delivery takes
/// the pending upcall, and the thread then reads as held at a fault. While the
/// upcall pends, a thread that reads so is at a fault of its own.
fn is_delivered(thread: u64) -> bool
{
    let mut word = [0u8; 8];
    syscall::cap_info(thread, CAP_INFO_THREAD_UPCALL)
        .is_ok_and(|flags| flags & THREAD_UPCALL_PENDING == 0)
        && syscall::thread_read_regs(thread, 0, &mut word)
            .is_ok_and(|read| read.held == THREAD_REGS_FAULT)
}

/// Whether `thread`, posted an upcall, runs no instruction before a handler
/// answers: it is in the delivery, or in a call with the upcall pending, which
/// the call's return delivers, or it ended.
fn is_suspended(thread: u64) -> bool
{
    let in_call = THREAD_UPCALL_IN_CALL | THREAD_UPCALL_PENDING;
    syscall::cap_info(thread, CAP_INFO_THREAD_UPCALL).is_ok_and(|flags| flags & in_call == in_call)
        || is_delivered(thread)
        || thread_cap_death(thread).is_some()
}

/// Whether `thread` is held at a fault with its upcall pending: at a fault of
/// its own, after which it runs on, or in the delivery of an earlier upcall.
fn is_behind(thread: u64) -> bool
{
    let mut word = [0u8; 8];
    syscall::cap_info(thread, CAP_INFO_THREAD_UPCALL)
        .is_ok_and(|flags| flags & THREAD_UPCALL_PENDING != 0)
        && syscall::thread_read_regs(thread, 0, &mut word)
            .is_ok_and(|read| read.held == THREAD_REGS_FAULT)
}

/// Wait until `thread` is suspended: `true`, or `false` once it has read as
/// [`is_behind`] for [`BEHIND_FOR`].
fn await_suspended(thread: u64, what: &str) -> bool
{
    let start = Instant::now();
    let mut behind = None;
    while !is_suspended(thread)
    {
        if !is_behind(thread)
        {
            behind = None;
        }
        else if behind.get_or_insert_with(Instant::now).elapsed() >= BEHIND_FOR
        {
            return false;
        }
        assert!(
            start.elapsed() < DELIVERY_TIMEOUT,
            "{what}: a thread was not suspended within {DELIVERY_TIMEOUT:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    true
}
