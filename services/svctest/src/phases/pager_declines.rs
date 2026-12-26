// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/pager_declines.rs

//! The faults memmgr declines whatever the state of its pool
//! (services/memmgr/docs/ipc-interface.md § Kernel-origin fault message), each
//! made by a child of `/system/tests/svctest`, since a declined fault of a
//! user-mode access ends its process unless an exception handler resolves it.
//!
//!   * **refused access** — memmgr declines a fault whose access the region's
//!     protection refuses, whether or not the page is backed: no backing
//!     satisfies such an access, so a resume would fault again forever. The
//!     child fetches an instruction from a read-write demand region before a
//!     read backs its page and after, then reads the page once the region is
//!     unregistered. Its own exception handler receives each fault as memmgr
//!     forwards it, checks memmgr's reason code (a refused access twice, then
//!     no region), and sends the child's main thread on to the next step.
//!   * **exception** — memmgr declines a fault that is no page fault. The
//!     child binds its exception class to its own memmgr cap and executes an
//!     illegal instruction; memmgr's decline ends it. A resume would have it
//!     fault again without end, which [`CHILD_BOUND`] turns into a failure.

use std::os::seraph::startup_info;
use std::os::seraph::thread::BuilderExt;
use std::process::{Command, ExitStatus, exit};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ipc::IpcMessage;
use syscall_abi::{
    EXIT_FAULT_BASE, EXIT_KILLED, FAULT_ACCESS_EXEC, FAULT_ACCESS_READ, FAULT_ACCESS_WRITE,
    FAULT_CLASS_EXCEPTION, FAULT_FORWARD_REASON_WORD, FAULT_KIND_VM, FAULT_LABEL,
    FAULT_REPLY_RESUME, PAGE_SIZE,
};

use crate::arch::current::{IP_OFFSET, REGS_SIZE, illegal_instruction};
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "pager_refused_access_declined",
            run: refused_access_phase,
        },
        Phase {
            name: "pager_exception_declined",
            run: exception_phase,
        },
    ]
}

/// Child-mode dispatch for the argv tokens this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    match role
    {
        REFUSED_ACCESS_ROLE => refused_access_main(),
        EXCEPTION_ROLE => exception_main(),
        _ =>
        {}
    }
}

/// argv[1] of the child of [`refused_access_phase`].
const REFUSED_ACCESS_ROLE: &str = "pager-refused-access";
/// argv[1] of the child of [`exception_phase`].
const EXCEPTION_ROLE: &str = "pager-exception";

/// How long a phase waits for its child to exit: a bound for a hang, not a
/// timing. A child makes at most three faults.
const CHILD_BOUND: Duration = Duration::from_secs(60);
/// The interval the wait for a child looks at it.
const CHILD_TICK: Duration = Duration::from_millis(10);

/// Exit code: the region, the handler's endpoint, thread or binding could not
/// be set up.
const CHILD_SETUP_FAILED: i32 = 2;
/// Exit code: a fetch from the read-write page ran on, or a read of the
/// unregistered one did.
const CHILD_NOT_DECLINED: i32 = 3;
/// Exit code: the first read of the read-write page did not read zero.
const CHILD_READ_NOT_ZERO: i32 = 4;
/// Exit code: memmgr refused to unregister the region.
const CHILD_UNREGISTER_FAILED: i32 = 5;
/// Exit code: the handler could not read or write the faulting thread's
/// registers, or receive or answer its fault.
const CHILD_HANDLER_FAILED: i32 = 6;
/// Exit code of a fault other than the step's, or forwarded for another
/// reason: this plus the step's index in [`STEPS`].
const CHILD_WRONG_FAULT: i32 = 10;

/// memmgr's decline code for a fault whose access the region refuses.
const DECLINE_ACCESS_REFUSED: u64 = 4;
/// memmgr's decline code for a fault outside every registered region.
const DECLINE_NO_REGION: u64 = 3;

/// The badge the child binds its own exception class with.
const HANDLER_BADGE: u64 = 0xDEC1;
/// Stack the handler thread has backed before the first fault.
const HANDLER_STACK_TOUCH: usize = 6 * 1024;

/// The page of the child's demand region.
static REGION_VA: AtomicU64 = AtomicU64::new(0);

/// One fault of the refused-access child.
struct Step
{
    /// The access the fault makes.
    access: u64,
    /// The reason memmgr forwards it with.
    reason: u64,
    /// Where the faulting thread goes on; `None` ends the child with success.
    next: Option<extern "C" fn() -> !>,
}

/// The refused-access child's faults, in order.
const STEPS: [Step; 3] = [
    Step {
        access: FAULT_ACCESS_EXEC,
        reason: DECLINE_ACCESS_REFUSED,
        next: Some(after_unbacked_fetch),
    },
    Step {
        access: FAULT_ACCESS_EXEC,
        reason: DECLINE_ACCESS_REFUSED,
        next: Some(after_backed_fetch),
    },
    Step {
        access: FAULT_ACCESS_READ,
        reason: DECLINE_NO_REGION,
        next: None,
    },
];

/// Run `/system/tests/svctest <role>` to its exit, within [`CHILD_BOUND`].
fn run_child(role: &str) -> ExitStatus
{
    let mut child = Command::new("/system/tests/svctest")
        .arg(role)
        .spawn()
        .unwrap_or_else(|e| panic!("spawn /system/tests/svctest {role} failed: {e}"));
    let start = Instant::now();
    loop
    {
        if let Some(status) = child
            .try_wait()
            .unwrap_or_else(|e| panic!("try_wait of the {role} child failed: {e}"))
        {
            std::os::seraph::log!("{role} exited: {status}");
            return status;
        }
        assert!(
            start.elapsed() < CHILD_BOUND,
            "the {role} child did not exit in {CHILD_BOUND:?}"
        );
        std::thread::sleep(CHILD_TICK);
    }
}

/// See the module documentation, **refused access**.
fn refused_access_phase(_: &Caps)
{
    let status = run_child(REFUSED_ACCESS_ROLE);
    assert!(
        status.success(),
        "the {REFUSED_ACCESS_ROLE} child's {status}: {CHILD_SETUP_FAILED}=setup failed, \
         {CHILD_NOT_DECLINED}=an access memmgr must decline ran on, {CHILD_READ_NOT_ZERO}=the \
         read-write page did not read zero, {CHILD_UNREGISTER_FAILED}=UNREGISTER_REGION refused, \
         {CHILD_HANDLER_FAILED}=the handler failed, {CHILD_WRONG_FAULT} and up=the fault of that \
         step was another or had another reason, a fault reason=the child was killed"
    );
    super::pager::assert_ram_identity();
}

/// See the module documentation, **exception**.
#[expect(
    clippy::cast_sign_loss,
    reason = "an exit reason is non-negative (fault 0x1000+vec, killed 0x2000), so the u64 cast \
              is lossless"
)]
fn exception_phase(_: &Caps)
{
    let status = run_child(EXCEPTION_ROLE);
    let reason = status
        .code()
        .expect("the pager-exception child's status carries its exit reason")
        as u64;
    assert!(
        (EXIT_FAULT_BASE..EXIT_KILLED).contains(&reason),
        "the {EXCEPTION_ROLE} child did not die of its fault: {status} \
         ({CHILD_SETUP_FAILED}=setup failed)"
    );
    super::pager::assert_ram_identity();
}

/// Child role: bind the exception class to memmgr and execute an illegal
/// instruction.
fn exception_main() -> !
{
    let info = startup_info();
    let own = info.self_thread;
    if syscall::thread_set_fault_handler(own, info.pager_endpoint_cap, FAULT_CLASS_EXCEPTION)
        .is_err()
        || syscall::thread_get_fault_handler(own, FAULT_CLASS_EXCEPTION)
            != Ok(Some(info.pager_badge))
    {
        exit(CHILD_SETUP_FAILED);
    }
    illegal_instruction()
}

/// Child role: set up the region and the handler, then make the first fault of
/// [`STEPS`]. Each later one is made by the function the handler sends this
/// thread on to.
fn refused_access_main() -> !
{
    let Ok(region) = std::os::seraph::register_demand_paged(1)
    else
    {
        exit(CHILD_SETUP_FAILED)
    };
    REGION_VA.store(region.va_start(), Ordering::Release);
    let Some(endpoint) = std::os::seraph::create_endpoint()
    else
    {
        exit(CHILD_SETUP_FAILED)
    };
    let Ok(send) = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, HANDLER_BADGE)
    else
    {
        exit(CHILD_SETUP_FAILED)
    };
    let main_thread = startup_info().self_thread;
    if std::thread::Builder::new()
        .spawn_backed::<HANDLER_STACK_TOUCH, _, _>(move || handler_main(endpoint, main_thread))
        .is_err()
        || syscall::thread_set_fault_handler(main_thread, send, FAULT_CLASS_EXCEPTION).is_err()
    {
        exit(CHILD_SETUP_FAILED);
    }
    fetch_from_region()
}

/// Call the region's page, which no protection it has lets run.
fn fetch_from_region() -> !
{
    let va = REGION_VA.load(Ordering::Acquire);
    // SAFETY: `va` is a page of a read-write demand region, so the call faults
    // on its first fetch, and the handler sends this thread on to a function
    // that never returns; were the page executable, it holds zeros at most, and
    // the process, a test child, ends whatever they do.
    let entry: extern "C" fn() = unsafe { core::mem::transmute(va as *const ()) };
    entry();
    exit(CHILD_NOT_DECLINED)
}

/// The read that backs the page, then the second fetch.
extern "C" fn after_unbacked_fetch() -> !
{
    let va = REGION_VA.load(Ordering::Acquire);
    // SAFETY: `va` is the page of a demand region this process registered,
    // which no reference covers; memmgr backs the read.
    if unsafe { std::ptr::read_volatile(va as *const u64) } != 0
    {
        exit(CHILD_READ_NOT_ZERO);
    }
    fetch_from_region()
}

/// Unregister the region, then read its page.
extern "C" fn after_backed_fetch() -> !
{
    let va = REGION_VA.load(Ordering::Acquire);
    let msg = IpcMessage::builder(ipc::memmgr_labels::UNREGISTER_REGION)
        .word(0, va)
        .word(1, PAGE_SIZE)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::ipc_call(
            startup_info().memmgr_endpoint,
            &msg,
            std::os::seraph::current_ipc_buf(),
        )
    };
    if !reply.is_ok_and(|r| r.label == ipc::memmgr_errors::SUCCESS)
    {
        exit(CHILD_UNREGISTER_FAILED);
    }
    // SAFETY: `va` is a page this process reserved, which nothing maps and no
    // reference covers; the read faults, and the handler ends the process.
    let _ = unsafe { std::ptr::read_volatile(va as *const u64) };
    exit(CHILD_NOT_DECLINED)
}

/// The handler thread: receive the main thread's fault of each of [`STEPS`] on
/// `endpoint`, forwarded by memmgr, and send the thread on.
fn handler_main(endpoint: u64, main_thread: u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let page = REGION_VA.load(Ordering::Acquire);
    for (step, index) in STEPS.iter().zip(0i32..)
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let Ok(fault) = (unsafe { ipc::ipc_recv(endpoint, ipc_buf) })
        else
        {
            exit(CHILD_HANDLER_FAILED)
        };
        let kinds = FAULT_ACCESS_READ | FAULT_ACCESS_WRITE | FAULT_ACCESS_EXEC;
        let expected = fault.label == FAULT_LABEL
            && fault.badge == HANDLER_BADGE
            && fault.word(0) == FAULT_KIND_VM
            && fault.word(1) & !(PAGE_SIZE - 1) == page
            && fault.word(2) & kinds == step.access
            && fault.word_count() > FAULT_FORWARD_REASON_WORD
            && fault.word(FAULT_FORWARD_REASON_WORD) & 0xFFFF_FFFF == step.reason;
        if !expected
        {
            exit(CHILD_WRONG_FAULT.saturating_add(index));
        }
        let Some(next) = step.next
        else
        {
            exit(0)
        };
        if !send_on(main_thread, next)
        {
            exit(CHILD_HANDLER_FAILED);
        }
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        if unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ipc_buf) }.is_err()
        {
            exit(CHILD_HANDLER_FAILED);
        }
    }
}

/// Have the fault-blocked `thread` resume at `next`; whether the kernel took
/// its registers. The stack is as a call leaves it at a function's entry: the
/// thread is at the first instruction of the function it called at the page.
fn send_on(thread: u64, next: extern "C" fn() -> !) -> bool
{
    let mut regs = [0u8; REGS_SIZE];
    if syscall::thread_read_regs(thread, 0, &mut regs).is_err()
    {
        return false;
    }
    let Some(ip) = regs
        .get_mut(IP_OFFSET..)
        .and_then(|rest| rest.first_chunk_mut::<8>())
    else
    {
        return false;
    };
    *ip = (next as *const () as u64).to_ne_bytes();
    // SAFETY: `thread` is this process's main thread, fault-blocked at the
    // entry of a call that ran no instruction, so it resumes at the entry of
    // `next`, which takes no argument and never returns, with the stack a call
    // leaves; the frames below stay as they are, and nothing returns to them.
    unsafe { syscall::thread_write_regs(thread, &regs) }.is_ok()
}
