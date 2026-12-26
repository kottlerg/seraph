// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/thread_bound.rs

//! The bound on the threads one process registers with procmgr
//! (`procmgr_labels::REGISTERED_THREADS_MAX`), and who pays for them.
//!
//! svctest declares itself undebuggable, so procmgr registers none of its
//! threads; the `thread-bound-child` role registers its main thread, which
//! procmgr does not compare with the ones it holds, until procmgr refuses it
//! `THREAD_LIMIT`, and once more. Each registration makes procmgr hold a
//! Thread capability and an entry on the process's behalf, and all of them
//! end with the child. Past `procmgr_labels::REGISTERED_THREADS_FREE` procmgr
//! takes a page on the child's account for every
//! `procmgr_labels::REGISTERED_THREADS_PER_PAGE` of them, which the child
//! reads in its own memory usage.

use std::process::Command;

use ipc::IpcMessage;
use ipc::procmgr_errors;
use ipc::procmgr_labels::{
    REGISTER_THREAD, REGISTERED_THREADS_FREE, REGISTERED_THREADS_MAX, REGISTERED_THREADS_PER_PAGE,
};
use syscall_abi::RIGHTS_THREAD;

use crate::bootstrap::Caps;
use crate::runner::Phase;

const PHASE: &str = "procmgr_thread_bound";

/// The argv token of the child.
const ROLE: &str = "thread-bound-child";

/// The threads the child's runtime may have registered before the child does:
/// a test allowance.
const RUNTIME_THREADS: usize = 8;

/// The child's exit codes: refused at the bound, refused another way,
/// refused before the bound, and the threads not paid for by the child.
const AT_THE_BOUND: i32 = 0;
const OTHER_REFUSAL: i32 = 1;
const BELOW_THE_BOUND: i32 = 2;
const NOT_PAID: i32 = 3;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: thread_bound_phase,
    }]
}

/// Child-mode dispatch: the child's role diverges, any other returns.
pub fn reentry_main(role: &str)
{
    if role == ROLE
    {
        std::process::exit(register_to_the_bound());
    }
}

/// Register the calling thread once: procmgr's reply label.
fn register() -> u64
{
    let thread = syscall::cap_derive(std::os::seraph::thread::current_thread_cap(), RIGHTS_THREAD)
        .expect("thread-bound-child: deriving a thread cap failed");
    let request = IpcMessage::builder(REGISTER_THREAD).cap(thread).build();
    let procmgr = std::os::seraph::startup_info().procmgr_endpoint;
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(procmgr, &request, std::os::seraph::current_ipc_buf()) }
        .expect("thread-bound-child: REGISTER_THREAD call failed")
        .label
}

/// The child: register until procmgr refuses, and give the exit code.
fn register_to_the_bound() -> i32
{
    let usage = || {
        super::budget::memory_usage()
            .expect("thread-bound-child: QUERY_MEMORY_USAGE failed")
            .0
    };
    let before = usage();
    let mut held = 0usize;
    let refusal = loop
    {
        match register()
        {
            procmgr_errors::SUCCESS if held < REGISTERED_THREADS_MAX =>
            {
                held = held.saturating_add(1);
            }
            label => break label,
        }
    };
    let again = register();
    let paid = usage().saturating_sub(before);
    std::os::seraph::log!(
        "thread-bound-child: {held} registrations taken for {paid} pages, then refused \
         {refusal:#x} and {again:#x}"
    );
    if (refusal, again) != (procmgr_errors::THREAD_LIMIT, procmgr_errors::THREAD_LIMIT)
    {
        return OTHER_REFUSAL;
    }
    if held.saturating_add(RUNTIME_THREADS) < REGISTERED_THREADS_MAX
    {
        return BELOW_THE_BOUND;
    }
    // The threads registered before the first reading only bring the first
    // page forward, by less than one page's worth.
    let least = held.saturating_sub(REGISTERED_THREADS_FREE) / REGISTERED_THREADS_PER_PAGE;
    if paid < least as u64
    {
        return NOT_PAID;
    }
    AT_THE_BOUND
}

/// See the module documentation.
fn thread_bound_phase(_caps: &Caps)
{
    let begun = std::time::Instant::now();
    let status = Command::new("/system/tests/svctest")
        .arg(ROLE)
        .status()
        .unwrap_or_else(|e| panic!("{PHASE}: spawning the child failed ({e})"));
    assert_eq!(
        status.code(),
        Some(AT_THE_BOUND),
        "{PHASE}: the child exited {status} ({OTHER_REFUSAL}=not refused THREAD_LIMIT, \
         {BELOW_THE_BOUND}=refused below {REGISTERED_THREADS_MAX}, {NOT_PAID}=no page of the \
         child's account for them)"
    );
    std::os::seraph::log!("{PHASE}: refused at the bound after {:?}", begun.elapsed());
}
