// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/vfsd_relay_caps.rs

//! The end of a cap a vfsd relay lent a filesystem driver that did not answer
//! (services/vfsd/docs/namespace-composition.md § Revocation).
//!
//! A request on a session's anchor can carry caps, which vfsd relays to the
//! driver. A driver derives what it likes from one, so it chooses how long the
//! revoke that takes the cap back lasts. `vfsd_relay_caps` is such a driver: as
//! a debugger of the `/esp` driver, svctest runs the syscalls it names on the
//! driver's main thread, every other thread of the driver suspended
//! ([`Driven`]).
//!
//! 1. The main thread stops at the return of the receive that delivers
//!    `FS_ADD_SESSION_ENDPOINT` for a new session's endpoint, and svctest reads
//!    the endpoint's receive cap from its IPC buffer. The driver then runs on
//!    until `PATH_ROOT /esp` has its root.
//! 2. svctest suspends vfsd's reaper and sends a request with a cap on that
//!    root. The main thread receives it on the session's endpoint, derives a cap
//!    from the one vfsd lent, and hands it to svctest in a call.
//! 3. svctest derives more caps from it than one call of `SYS_CAP_REVOKE` ends,
//!    and lets the driver go on. Its next receive ends vfsd's call, unanswered.
//!
//! The request is then refused `IO_ERROR` with at most what one call ends
//! gone, so the thread that relayed it made one call, whatever the driver
//! derived. Once the reaper runs again nothing derived from the lent cap is
//! left, and the driver serves the session as before.

use std::time::{Duration, Instant};

use ipc::IpcMessage;
use ipc::{fs_errors, fs_labels, vfsd_errors};
use process_layout::IPC_BUFFER_WINDOW;
use syscall_abi::{
    FAULT_CLASS_EXCEPTION, FAULT_EXC_BREAKPOINT, FAULT_KIND_EXCEPTION, FAULT_LABEL,
    FAULT_REPLY_RESUME, MSG_CAP_HANDLES_WORD, MSG_DATA_WORDS_MAX, PAGE_SIZE, PageRun,
    SYS_CAP_DERIVE, SYS_IPC_CALL, SYS_IPC_RECV, SYS_IPC_REPLY_RECV, SyscallError, THREAD_MEM_TEXT,
    THREAD_REGS_SYSCALL, ipc_call_count_arg,
};

use super::crash::{DEBUGGER_BADGE, badge_named};
use super::unmount::{assert_copies_end, derive_copies, is_live};
use super::vfsd_sessions::{
    ALL, ESP_DRIVER_NAME, assert_live_dir, call, derive, end, endpoint, list_threads_after,
    minter_of, open, path_root, threads_of, vfsd_reapers,
};
use crate::arch::current::{
    BREAKPOINT, IP_OFFSET, REGS_SIZE, SYSCALL_ARGS_OFFSETS, SYSCALL_INSN, SYSCALL_INSN_BEFORE_IP,
    SYSCALL_NR_OFFSET, SYSCALL_RET_OFFSET,
};
use crate::bootstrap::Caps;
use crate::runner::Phase;
use crate::suspend::{Regs, Suspended, Suspender, set_word};

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: relay_caps_phase,
    }]
}

const PHASE: &str = "vfsd_relay_caps";

/// How long each step of the driver's main thread may take. A test wait bound,
/// below vfsd's own on the relay (docs/limits.md § vfsd and namespace,
/// `FALLTHROUGH_TIMEOUT`).
const STEP_MS: u32 = 5_000;

/// The most capabilities one call of `SYS_CAP_REVOKE` ends (the kernel's
/// `MAX_REVOKE_EDITS`; core/kernel/docs/syscalls.md § `SYS_CAP_REVOKE`).
const ONE_CALL: usize = 256;

/// How many more may go between that call and svctest's count: while a revoke
/// is unfinished, every derive in the system ends two of what it has left
/// (core/kernel/docs/capability-internals.md § Unfinished Revokes), and other
/// processes run meanwhile. Below what a second call would end.
const DERIVES_ELSEWHERE: usize = 64;

/// The main thread of a filesystem driver, parked in the receive of its service
/// loop when made, whose syscalls svctest names. A breakpoint after the syscall
/// instruction of that receive stops the thread at the return of each. Every
/// other thread of the driver must be suspended while it is planted, since they
/// can run the same instruction.
struct Driven
{
    authority: u64,
    process: u64,
    thread: u64,
    /// The endpoint the thread's breakpoints are delivered to, and the
    /// debugger's SEND on it its exception class is bound to.
    endpoint: u64,
    send: u64,
    /// The address of the thread's IPC buffer page.
    buffer: u64,
    /// The address past the syscall instruction, where the breakpoint goes, and
    /// the bytes it displaces.
    after: u64,
    displaced: [u8; BREAKPOINT.len()],
}

impl Driven
{
    /// Bind the exception class of `thread`, the main thread of `process`,
    /// once it is parked in a receive.
    fn new(authority: u64, process: u64, thread: u64) -> Self
    {
        let at = word(&parked_in_receive(thread), IP_OFFSET).wrapping_sub(SYSCALL_INSN_BEFORE_IP);
        let after = at.wrapping_add(SYSCALL_INSN.len() as u64);
        let mut displaced = [0u8; BREAKPOINT.len()];
        syscall::thread_read_mem(thread, after, &mut displaced)
            .unwrap_or_else(|e| panic!("{PHASE}: reading the driver's text ({e})"));
        let endpoint = endpoint(PHASE);
        let send = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, DEBUGGER_BADGE)
            .unwrap_or_else(|e| panic!("{PHASE}: a debugger's SEND ({e})"));
        syscall::thread_set_fault_handler(thread, send, FAULT_CLASS_EXCEPTION)
            .unwrap_or_else(|e| panic!("{PHASE}: binding the main thread's exceptions ({e})"));
        Self {
            authority,
            process,
            thread,
            endpoint,
            send,
            buffer: ipc_buffer(thread),
            after,
            displaced,
        }
    }

    /// Write `bytes` where the breakpoint goes, on a page of the driver's own.
    fn write_text(&self, bytes: &[u8])
    {
        // SAFETY: the thread is another process's, so the write touches none of
        // svctest's memory.
        let write = || unsafe {
            syscall::thread_write_mem(self.thread, self.after, bytes, THREAD_MEM_TEXT)
        };
        let mut written = write();
        if written == Err(SyscallError::InvalidState as i64)
        {
            // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer
            // page.
            let private = unsafe {
                ipc::make_private(
                    self.authority,
                    self.process,
                    self.after & !(PAGE_SIZE - 1),
                    PAGE_SIZE,
                    std::os::seraph::current_ipc_buf(),
                )
            };
            assert!(private, "{PHASE}: MAKE_PRIVATE of the driver's text failed");
            written = write();
        }
        written.unwrap_or_else(|e| panic!("{PHASE}: writing the driver's text ({e})"));
    }

    fn plant(&self)
    {
        self.write_text(&BREAKPOINT);
    }

    fn unplant(&self)
    {
        self.write_text(&self.displaced);
    }

    /// Write word `index` of the thread's IPC buffer.
    fn set_buffer(&self, index: usize, value: u64)
    {
        // SAFETY: as in `write_text`.
        unsafe { syscall::thread_write_mem(self.thread, self.at(index), &value.to_ne_bytes(), 0) }
            .unwrap_or_else(|e| panic!("{PHASE}: writing the driver's IPC buffer ({e})"));
    }

    /// Word `index` of the thread's IPC buffer.
    fn buffer_word(&self, index: usize) -> u64
    {
        let mut bytes = [0u8; 8];
        syscall::thread_read_mem(self.thread, self.at(index), &mut bytes)
            .unwrap_or_else(|e| panic!("{PHASE}: reading the driver's IPC buffer ({e})"));
        u64::from_ne_bytes(bytes)
    }

    fn at(&self, index: usize) -> u64
    {
        self.buffer.wrapping_add((index as u64).wrapping_mul(8))
    }

    /// Forget the count of a delivery's caps, which the kernel writes only for
    /// one that carries some.
    fn expect_caps(&self)
    {
        self.set_buffer(MSG_DATA_WORDS_MAX, 0);
    }

    /// The first of the `count` caps the last delivery carried.
    fn delivered(&self, count: u64, what: &str) -> u64
    {
        assert_eq!(
            self.buffer_word(MSG_DATA_WORDS_MAX),
            count,
            "{PHASE}: the caps the driver received with {what}"
        );
        self.buffer_word(MSG_CAP_HANDLES_WORD)
    }

    /// Make `regs`, those of the thread stopped at the breakpoint, the ones with
    /// which it issues syscall `nr` with `args`, and stops at its return. A
    /// thread still in the receive cannot be aimed: on riscv64 its registers
    /// name that `ecall` already, so the kernel steps past it on resume
    /// (docs/fault-handling.md § Delivery points).
    fn aim(&self, regs: &mut Regs, nr: u64, args: [u64; 4])
    {
        let at = self.after.wrapping_sub(SYSCALL_INSN.len() as u64);
        set_word(regs, IP_OFFSET, at, PHASE);
        set_word(regs, SYSCALL_NR_OFFSET, nr, PHASE);
        for (offset, arg) in SYSCALL_ARGS_OFFSETS.into_iter().zip(args)
        {
            set_word(regs, offset, arg, PHASE);
        }
    }

    /// Wait for the thread to stop at the breakpoint; its registers there. This
    /// thread owes it the answer from then on.
    fn stopped(&self, what: &str) -> Regs
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv_timeout(self.endpoint, ipc_buf, STEP_WAIT_MS) }
            .unwrap_or_else(|e| panic!("{PHASE}: the driver did not stop after {what} ({e})"));
        assert!(
            msg.label == FAULT_LABEL
                && msg.word(0) == FAULT_KIND_EXCEPTION
                && msg.word(1) == FAULT_EXC_BREAKPOINT,
            "{PHASE}: no breakpoint after {what} (label {:#x}, kind {}, code {})",
            msg.label,
            msg.word(0),
            msg.word(1)
        );
        let mut regs = [0u8; REGS_SIZE];
        syscall::thread_read_regs(self.thread, 0, &mut regs)
            .unwrap_or_else(|e| panic!("{PHASE}: the driver's registers after {what} ({e})"));
        regs
    }

    /// Let the thread, stopped at the breakpoint, run on from `regs`.
    fn go_on(&self, regs: &Regs)
    {
        // SAFETY: the thread is another process's, so what it runs from these
        // registers touches none of svctest's memory.
        unsafe { syscall::thread_write_regs(self.thread, regs) }
            .unwrap_or_else(|e| panic!("{PHASE}: writing the driver's registers ({e})"));
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ipc_buf) }
            .unwrap_or_else(|e| panic!("{PHASE}: resuming the driver ({e})"));
    }

    /// Give the thread's exceptions back to crashd, and the driver its threads.
    fn end(self, threads: Vec<u64>)
    {
        super::logd_restart::detach(self.authority, self.process, threads, PHASE);
        let _ = syscall::cap_delete(self.send);
        let _ = syscall::cap_delete(self.endpoint);
    }
}

/// How long svctest waits for a stop: past [`STEP_MS`], so a syscall of the
/// driver's that ends by that bound still reaches the breakpoint.
const STEP_WAIT_MS: u64 = 2 * STEP_MS as u64;

/// The registers of `thread`, once it is parked in a receive, its own or the
/// one its last reply rode.
fn parked_in_receive(thread: u64) -> Regs
{
    let start = Instant::now();
    loop
    {
        let mut regs = [0u8; REGS_SIZE];
        if syscall::thread_read_regs(thread, 0, &mut regs)
            .is_ok_and(|read| read.held == THREAD_REGS_SYSCALL)
            && matches!(
                word(&regs, SYSCALL_NR_OFFSET),
                SYS_IPC_RECV | SYS_IPC_REPLY_RECV
            )
        {
            return regs;
        }
        assert!(
            start.elapsed() < Duration::from_millis(STEP_WAIT_MS),
            "{PHASE}: the driver's main thread never waited in a receive"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// The address of the IPC buffer page of `thread`, a process's main thread: the
/// one page mapped in the window that page is placed in.
fn ipc_buffer(thread: u64) -> u64
{
    let mut runs = [PageRun::default(); 1];
    syscall::thread_list_pages(thread, IPC_BUFFER_WINDOW.base, &mut runs)
        .unwrap_or_else(|e| panic!("{PHASE}: listing the driver's pages ({e})"));
    let [run] = runs;
    assert!(
        IPC_BUFFER_WINDOW.contains(run.va) && run.pages == 1,
        "{PHASE}: {run:?} is no IPC buffer page"
    );
    run.va
}

/// The word of `regs` at `offset`.
fn word(regs: &Regs, offset: usize) -> u64
{
    regs.get(offset..offset.saturating_add(8))
        .and_then(|bytes| bytes.try_into().ok())
        .map_or(0, u64::from_ne_bytes)
}

/// The threads of `threads`, all of a process's, but its main thread.
fn others(threads: &[u64]) -> &[u64]
{
    threads.get(1..).unwrap_or_default()
}

/// See the module documentation.
fn relay_caps_phase(caps: &Caps)
{
    let minter = minter_of(caps, PHASE);
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    let process = badge_named(authority, ESP_DRIVER_NAME)
        .unwrap_or_else(|| panic!("{PHASE}: no driver of /esp is listed"));
    let mut threads = threads_of(authority, process, PHASE);
    let main = *threads
        .first()
        .unwrap_or_else(|| panic!("{PHASE}: the /esp driver lists no thread"));

    // 1. The session's endpoint, as the driver is handed it.
    let suspended = Suspended::new(others(&threads), PHASE);
    let driven = Driven::new(authority, process, main);
    driven.expect_caps();
    driven.plant();
    let session = open(minter, PHASE);
    let reaching = std::thread::spawn(move || {
        let root = path_root(minter, &session, "/esp", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
        (session, root)
    });
    let mut regs = driven.stopped("a receive on its service endpoint");
    let receive = driven.delivered(2, "FS_ADD_SESSION_ENDPOINT");
    driven.unplant();
    set_word(&mut regs, IP_OFFSET, driven.after, PHASE);
    driven.go_on(&regs);
    drop(suspended);
    let (session, root) = reaching
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: PATH_ROOT /esp failed"));

    // 2. The cap vfsd lends the driver, and one the driver derives from it.
    let reapers = vfsd_reapers(authority, PHASE);
    let held_reapers = Suspended::new(&reapers, PHASE);
    // The endpoint may have started its receive thread.
    list_threads_after(authority, process, &mut threads, PHASE);
    let suspended = Suspended::new(others(&threads), PHASE);
    parked_in_receive(main);
    let own = endpoint(PHASE);
    let sent = derive(own, syscall::RIGHTS_EP_SEND_GRANT, PHASE);
    let upcalls = Suspender::new(PHASE);
    // The upcall ends the receive. The thread is sent to the breakpoint, and
    // goes on past that receive, which may be another than the breakpoint's,
    // once svctest is done.
    let mut idle = [0u8; REGS_SIZE];
    upcalls.redirect(main, PHASE, |regs| {
        let at = word(regs, IP_OFFSET).wrapping_sub(SYSCALL_INSN_BEFORE_IP);
        let past = at.wrapping_add(SYSCALL_INSN.len() as u64);
        set_word(regs, IP_OFFSET, past, PHASE);
        idle = *regs;
        set_word(regs, IP_OFFSET, driven.after, PHASE);
    });
    driven.plant();
    upcalls.resume(main, PHASE);
    driven.stopped("its interrupted receive");
    driven.expect_caps();
    let mut step = idle;
    driven.aim(&mut step, SYS_IPC_RECV, [receive, u64::from(STEP_MS), 0, 0]);
    driven.go_on(&step);
    let asking = std::thread::spawn(move || {
        let request = IpcMessage::builder(fs_labels::FS_OPEN).cap(sent).build();
        call(root, &request, "a request with a cap on the /esp root").label
    });
    driven.stopped("a receive on the session's endpoint");
    let lent = driven.delivered(1, "the relayed request");
    step = idle;
    driven.aim(&mut step, SYS_CAP_DERIVE, [lent, syscall::RIGHTS_ALL, 0, 0]);
    driven.go_on(&step);
    let derived = word(&driven.stopped("a derive"), SYSCALL_RET_OFFSET);
    driven.set_buffer(MSG_CAP_HANDLES_WORD, derived);
    driven.aim(
        &mut step,
        SYS_IPC_CALL,
        [lent, HAND_OVER, ipc_call_count_arg(0, STEP_MS), 1],
    );
    driven.go_on(&step);
    let handed = handed_over(own);

    // 3. More below it than one call ends, and the relay cut off.
    let copies = derive_copies(handed, PHASE);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_reply(&IpcMessage::new(HAND_OVER), ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: answering the driver's call ({e})"));
    driven.stopped("its call to svctest");
    driven.unplant();
    driven.go_on(&idle);
    let refusal = asking
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the request's thread panicked"));
    let live = left_by_one_call(&copies);
    assert_eq!(
        refusal,
        fs_errors::IO_ERROR,
        "{PHASE}: the reply to a request whose relay was cut off"
    );

    drop(held_reapers);
    assert_copies_end(&copies, PHASE);
    assert_copies_end(&[handed], PHASE);
    drop(suspended);
    assert_live_dir(root, "the /esp root once its driver runs again");
    driven.end(threads);
    for cap in reapers.into_iter().chain([own, root])
    {
        let _ = syscall::cap_delete(cap);
    }
    end(minter, &session, PHASE);
    std::os::seraph::log!(
        "{PHASE}: vfsd answered with {live} of the {} caps its driver derived left to its reaper",
        copies.len()
    );
}

/// How many of `copies` vfsd left when it answered, which is what one call of
/// its revoke does.
fn left_by_one_call(copies: &[u64]) -> usize
{
    let live = copies.iter().filter(|&&copy| is_live(copy)).count();
    assert!(
        copies.len().saturating_sub(live) <= ONE_CALL + DERIVES_ELSEWHERE,
        "{PHASE}: vfsd ended {} caps of the driver's before it answered, more than the {ONE_CALL} \
         of one call",
        copies.len().saturating_sub(live)
    );
    assert!(
        live < copies.len(),
        "{PHASE}: vfsd ended none of the driver's caps before it answered"
    );
    live
}

/// The label of the call in which the driver's main thread hands svctest a cap.
const HAND_OVER: u64 = 1;

/// The cap the driver's main thread hands svctest in a call on `own`, which
/// svctest then owes an answer.
fn handed_over(own: u64) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let msg = unsafe { ipc::ipc_recv_timeout(own, ipc_buf, STEP_WAIT_MS) }
        .unwrap_or_else(|e| panic!("{PHASE}: the driver did not call svctest ({e})"));
    match *msg.caps()
    {
        [cap] => cap,
        ref caps => panic!("{PHASE}: the driver's call carried {} caps", caps.len()),
    }
}
