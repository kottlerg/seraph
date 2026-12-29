// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/test-fault/src/main.rs

//! Test-only fault-injection driver for devmgr's on-demand bind, driver
//! settle, mid-bootstrap teardown, and withdrawal.
//!
//! It declares QEMU's `pci-testdev` (PCI `1b36:0005`), which only the test
//! launches attach (`cargo xtask run --test-devices`), and is installed in
//! `/system/tests/drivers/`, which no drivers-directory pass of the boot lists:
//! devmgr binds it only when svctest sends `BIND_DRIVERS` with a cap on that
//! directory. devmgr delivers each instance the resource list of
//! `driver_binding::resources`, from which the instance takes its role
//! (`ipc::test_fault_labels`):
//!
//! - a function with no BAR 2 reports `DRIVER_READY` and serves `FAULT_PING`
//!   and `FAULT_EXIT`; `FAULT_EXIT` replies and then exits without receiving
//!   again, so a call queued after it reaches a dead driver, which devmgr
//!   withdraws; `FAULT_WORKER` replies, then receives nothing more and starts
//!   a thread that faults, the death of a driver by a worker thread's fault;
//! - a function whose BAR 2 is `HANG_BAR_BYTES` long takes the whole list,
//!   then holds `HOLD_BYTES` of touched memory, leaves devmgr's settle a wake
//!   whose call has expired, and neither reports ready nor exits, so the
//!   settle ends at its bound and destroys it;
//! - a function whose BAR 2 is `ORPHAN_BAR_BYTES` long holds `HOLD_BYTES`
//!   once that BAR's round arrives and answers the next round with a request
//!   devmgr's bootstrap server refuses, so devmgr destroys it before its
//!   bootstrap ends;
//! - a function whose BAR 2 is `DIE_BAR_BYTES` long exits once that BAR's
//!   round arrives, without its next request, so devmgr's wait for that
//!   request sees the death and abandons the bind.
//!
//! svctest watches the held memory return to memmgr in both fault cases.

use driver_binding::decl::{Declaration, Interrupt, Match, Reset, Tier};
use driver_binding::resources::{Resource, ResourceList};
use ipc::gate::gate;
use ipc::{IpcMessage, test_fault_labels};
use std::os::seraph::startup_info;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use syscall_abi::SyscallError;

driver_binding::driver_declaration!(Declaration {
    name: "test-fault",
    class: Some("test-fault"),
    matches: &[Match::PciId {
        vendor: 0x1b36,
        device: 0x0005,
    }],
    instance_limit: None,
    interrupt: Interrupt::NONE,
    dma: false,
    dma_width: None,
    phys_access: false,
    reset: Reset::None,
    tier: Tier::Auxiliary,
    kept: false,
});

/// A round request whose label is not `bootstrap::REQUEST`, so the request
/// gate of devmgr's `serve_round_watched` refuses it and the spawn fails
/// mid-bootstrap.
const BAD_ROUND_LABEL: u64 = 0x7E57_0000;

/// The PCI index of the BAR whose length selects the role.
const ROLE_BAR: u8 = 2;

/// The BAR 2 length of a resource round, if the round delivers BAR 2.
fn role_bar_bytes(list: &ResourceList) -> Option<u64>
{
    list.resources().iter().find_map(|r| match *r
    {
        Resource::Mmio {
            bar: Some(ROLE_BAR),
            bytes,
            ..
        } => Some(bytes),
        Resource::Mmio { .. } | Resource::IoPort { .. } | Resource::Interrupt { .. } => None,
    })
}

fn main() -> !
{
    std::os::seraph::log::register_name(b"test-fault");
    let info = startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();
    let creator = info.creator_endpoint;
    if creator == 0
    {
        std::os::seraph::log!("no creator endpoint");
        syscall::thread_exit();
    }

    // Request the rounds one at a time, so the orphan role can refuse, and
    // the die role skip, the round after its BAR 2 arrives instead of
    // finishing the list.
    let mut list = ResourceList::new();
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let Ok(round) = (unsafe { ipc::bootstrap::request_round(creator, ipc_buf) })
        else
        {
            std::os::seraph::log!("bootstrap round failed");
            syscall::thread_exit();
        };
        match list.absorb(&round)
        {
            Ok(true) => break,
            Ok(false) => match role_bar_bytes(&list)
            {
                Some(test_fault_labels::ORPHAN_BAR_BYTES) => orphan(creator, ipc_buf),
                Some(test_fault_labels::DIE_BAR_BYTES) =>
                {
                    std::os::seraph::log!("exiting before the next round");
                    syscall::thread_exit();
                }
                _ =>
                {}
            },
            Err(_) =>
            {
                std::os::seraph::log!("resource list does not decode");
                syscall::thread_exit();
            }
        }
    }
    // A list holding an IOMMU unit is an IOMMU record's, not this device's.
    let Some(eps) = list.endpoints().filter(|_| !list.holds_units())
    else
    {
        syscall::thread_exit();
    };
    if role_bar_bytes(&list) == Some(test_fault_labels::HANG_BAR_BYTES)
    {
        hang(eps.devmgr_query, ipc_buf);
    }

    // SAFETY: ipc_buf is the registered IPC buffer page.
    if let Err(e) = unsafe { ipc::report_driver_ready(eps.devmgr_query, ipc_buf) }
    {
        std::os::seraph::log!("DRIVER_READY failed, {}", e);
        syscall::thread_exit();
    }
    serve(eps.service, ipc_buf);
}

/// Touch [`test_fault_labels::HOLD_BYTES`] of memory: `vec!` writes every
/// byte, faulting the pages in.
fn touch(why: &str) -> Vec<u8>
{
    let held = std::vec![0xA5u8; test_fault_labels::HOLD_BYTES];
    std::os::seraph::log!(
        "holding {}, role={}",
        byte_size::ByteSize(test_fault_labels::HOLD_BYTES as u64),
        why
    );
    held
}

/// Hold `held` for the rest of the process's life; `black_box` keeps the
/// buffer observable, so the stores are not elided. Only devmgr's
/// `DESTROY_PROCESS` ends the process, and only that returns the pages to
/// memmgr, which the harness observes.
fn hold(held: &[u8]) -> !
{
    loop
    {
        core::hint::black_box(held);
        let _ = syscall::thread_sleep(u64::from(u32::MAX));
    }
}

/// The hang role: leave the settle a lapsed wake on `devmgr`, the batch's
/// driver endpoint, and never report ready.
fn hang(devmgr: u64, ipc_buf: *mut u64) -> !
{
    let held = touch("hang");
    match lapse_call(devmgr, ipc_buf)
    {
        Ok(()) => std::os::seraph::log!("{}", test_fault_labels::CALL_LAPSED),
        Err(why) => std::os::seraph::log!("no call to devmgr lapsed: {}", why),
    }
    hold(&held)
}

/// How long [`lapse_call`]'s threads hold the CPUs at most, should the call
/// they wait for never end.
const LAPSE_HOLD: Duration = Duration::from_secs(1);

/// Wake devmgr's settle with a call that has left the driver endpoint before
/// devmgr receives it. A first call, which only a settle answers, shows that
/// the settle has begun. Then a thread on every CPU spins at this driver's
/// level, which is above devmgr's (`ipc::sched_policy`), so devmgr, woken by
/// the second call, does not run until the threads end, and that call expires
/// after 1 ms. devmgr then takes the wake and finds nothing queued.
///
/// # Errors
/// Returns what kept the second call from expiring.
fn lapse_call(devmgr: u64, ipc_buf: *mut u64) -> Result<(), &'static str>
{
    let info = IpcMessage::new(ipc::devmgr_labels::QUERY_DEVICE_INFO);
    // SAFETY: ipc_buf is the registered IPC buffer page.
    unsafe { ipc::ipc_call(devmgr, &info, ipc_buf) }.map_err(|_| "the settle did not answer")?;

    let cpus = std::thread::available_parallelism()
        .map_err(|_| "the CPU count is unknown")?
        .get();
    let go = Arc::new(AtomicBool::new(false));
    let spinning = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let mut spinners = Vec::with_capacity(cpus);
    for cpu in 0..cpus
    {
        let shared = (go.clone(), spinning.clone(), done.clone());
        let spawned = std::thread::Builder::new()
            .name("test-fault-spin".into())
            .spawn(move || spin_on(cpu, &shared.0, &shared.1, &shared.2));
        match spawned
        {
            Ok(spinner) => spinners.push(spinner),
            Err(_) => done.store(true, Ordering::Release),
        }
    }
    go.store(true, Ordering::Release);
    let began = Instant::now();
    while spinning.load(Ordering::Acquire) < cpus && began.elapsed() < LAPSE_HOLD
    {
        let _ = syscall::thread_sleep(1);
    }
    let held = spinning.load(Ordering::Acquire) == cpus && !done.load(Ordering::Acquire);
    // SAFETY: as above.
    let call = unsafe { ipc::ipc_call_timeout(devmgr, &info, ipc_buf, 1) };
    done.store(true, Ordering::Release);
    for spinner in spinners
    {
        let _ = spinner.join();
    }
    match call
    {
        _ if !held => Err("a CPU was not held"),
        Err(e) if e == SyscallError::WouldBlock as i64 => Ok(()),
        Err(_) => Err("the call failed"),
        Ok(_) => Err("devmgr answered"),
    }
}

/// One spinning thread of [`lapse_call`], on `cpu`: asleep until `go`, so that
/// every thread is made first, then counted in `spinning` and busy until
/// `done` or [`LAPSE_HOLD`]. A thread that cannot be pinned is not counted.
fn spin_on(cpu: usize, go: &AtomicBool, spinning: &AtomicUsize, done: &AtomicBool)
{
    let thread = std::os::seraph::thread::current_thread_cap();
    let pinned =
        u32::try_from(cpu).is_ok_and(|cpu| syscall::thread_set_affinity(thread, cpu).is_ok());
    // The wake after a sleep puts the thread on its CPU, so it sleeps once even
    // when `go` is already set.
    let _ = syscall::thread_sleep(1);
    while !go.load(Ordering::Acquire)
    {
        let _ = syscall::thread_sleep(1);
    }
    if !pinned
    {
        return;
    }
    spinning.fetch_add(1, Ordering::AcqRel);
    let began = Instant::now();
    while !done.load(Ordering::Acquire) && began.elapsed() < LAPSE_HOLD
    {
        core::hint::spin_loop();
    }
}

/// The orphan role: touch the memory first, so it is held whether or not
/// devmgr replies to the refused request, then answer the next round with a
/// request devmgr refuses, and hold the memory until devmgr destroys the
/// process.
fn orphan(creator: u64, ipc_buf: *mut u64) -> !
{
    let held = touch("orphan");
    let bad = IpcMessage::new(BAD_ROUND_LABEL);
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe { ipc::ipc_call(creator, &bad, ipc_buf) };
    hold(&held)
}

/// Serve `FAULT_PING` until a `FAULT_EXIT`, then exit after its delay
/// without receiving again.
fn serve(service_ep: u64, ipc_buf: *mut u64) -> !
{
    let mut guard = ipc::recv_guard::RecvGuard::new(|_, _| {});
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let msg = match unsafe { ipc::ipc_recv(service_ep, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        let admitted = gate(&test_fault_labels::TABLE, &msg);
        let reply = match &admitted
        {
            Ok(_) => IpcMessage::new(ipc::devmgr_errors::SUCCESS),
            Err(refused) => refused.reply(),
        };
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let _ = unsafe { ipc::ipc_reply(&reply, ipc_buf) };
        match admitted.map(|request| request.op())
        {
            Ok(test_fault_labels::Op::Exit) =>
            {
                let _ = syscall::thread_sleep(test_fault_labels::FAULT_EXIT_DELAY_MS);
                std::os::seraph::log!("exiting on FAULT_EXIT");
                syscall::thread_exit();
            }
            Ok(test_fault_labels::Op::Worker) => fault_worker(),
            Ok(test_fault_labels::Op::Ping) | Err(_) =>
            {}
        }
    }
}

/// Start a thread that takes a terminal fault after
/// [`test_fault_labels::FAULT_EXIT_DELAY_MS`], and park the main thread
/// without receiving again: only the worker's fault ends the process, through
/// procmgr's teardown, which posts no death for the main thread.
fn fault_worker() -> !
{
    let spawned = std::thread::Builder::new()
        .name("test-fault-worker".into())
        .spawn(|| {
            let _ = syscall::thread_sleep(test_fault_labels::FAULT_EXIT_DELAY_MS);
            std::os::seraph::log!("worker thread faulting on FAULT_WORKER");
            // SAFETY: deliberately invalid: the null write faults, and no
            // handler maps the null page, so the fault is terminal.
            unsafe {
                core::ptr::write_volatile(core::ptr::null_mut::<u8>(), 0x42);
            }
        });
    if spawned.is_err()
    {
        std::os::seraph::log!("FAULT_WORKER thread not started");
        syscall::thread_exit();
    }
    loop
    {
        let _ = syscall::thread_sleep(u64::from(u32::MAX));
    }
}
