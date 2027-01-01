// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/goldfish-rtc/src/main.rs

//! Seraph Goldfish RTC driver (QEMU `virt` RISC-V).
//!
//! devmgr binds it to the platform device record a platform description
//! table names `google,goldfish-rtc` (`0x101000` on QEMU virt) and delivers
//! the record's register page as an `Mmio` range, with the driver's service
//! endpoint and its devmgr query cap, in a resource list
//! (`driver_binding::resources`). Once the page is mapped it
//! reports ready (`devmgr_labels::DRIVER_READY`) on the query cap,
//! immediately before its service loop: devmgr serves the driver's endpoint
//! only after that report. Implements the one-label RTC driver contract
//! ([`rtc_labels::RTC_GET_EPOCH_TIME`]).
//!
//! It is kept through a system sleep. At devmgr's `SUSPEND` it leaves the clock
//! raising no interrupt but the alarm it sets for a timed wake.

use driver_binding::resources::{self, PlatformDelivery, Resource};
use driver_power::alarm::{Alarm, AlarmClock, WakeLine};
use driver_power::{Control, Gate};
use goldfish_rtc::{Registers, WINDOW_BYTES};
use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, rtc_errors, rtc_labels};
use std::os::seraph::{reserve_pages, startup_info};
use std::sync::Arc;
use syscall_abi::PAGE_SIZE;

// The register offsets and sequences live in the crate's library
// (`goldfish_rtc`).

// ── Declaration ────────────────────────────────────────────────────────────

// What devmgr binds this driver to and how it starts it
// (docs/driver-binding.md § Driver Declarations).
driver_binding::driver_declaration!(driver_binding::decl::Declaration {
    name: "goldfish-rtc",
    class: Some("rtc"),
    matches: &[driver_binding::decl::Match::Platform("google,goldfish-rtc")],
    instance_limit: Some(1),
    // The alarm's. Without one the clock is served and no alarm set.
    interrupt: driver_binding::decl::Interrupt::OPTIONAL,
    dma: false,
    dma_width: None,
    phys_access: false,
    reset: driver_binding::decl::Reset::None,
    tier: driver_binding::decl::Tier::Auxiliary,
    kept: true,
});

// ── Bootstrap ──────────────────────────────────────────────────────────────

/// Receive the resource list (`driver_binding::resources`): the RTC's
/// register page as an `Mmio` range, and the endpoints. `None` unless the
/// range is page-aligned, holds the driver's registers, and spans at most one
/// page, so its cap maps into a one-page reservation.
fn bootstrap(creator_endpoint: u64, ipc_buf: *mut u64) -> Option<(u64, PlatformDelivery)>
{
    if creator_endpoint == 0
    {
        return None;
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let list = unsafe { resources::receive(creator_endpoint, ipc_buf) }.ok()?;
    let device = PlatformDelivery::from_list(&list)?;
    let Resource::Mmio {
        cap, phys, bytes, ..
    } = device.registers
    else
    {
        return None;
    };
    let fits = phys % PAGE_SIZE == 0 && (WINDOW_BYTES as u64..=PAGE_SIZE).contains(&bytes);
    fits.then_some((cap, device))
}

// ── Register page ──────────────────────────────────────────────────────────

/// The clock: its register page, mapped at this address for the process's
/// lifetime. The clock's gate holds it.
struct Clock
{
    base_va: u64,
}

impl Clock
{
    /// The address of the register at `offset`, inside the mapped page.
    fn register(&self, offset: usize) -> *mut u32
    {
        assert!(offset < WINDOW_BYTES && offset.is_multiple_of(4));
        // Inside the mapped page: no saturation.
        self.base_va.saturating_add(offset as u64) as *mut u32
    }
}

impl Registers for Clock
{
    fn read(&mut self, offset: usize) -> u32
    {
        // SAFETY: the address is in the page mapped for the process's lifetime,
        // naturally aligned.
        unsafe { core::ptr::read_volatile(self.register(offset)) }
    }

    fn write(&mut self, offset: usize, value: u32)
    {
        // SAFETY: as for the read; the page is mapped writable.
        unsafe { core::ptr::write_volatile(self.register(offset), value) };
    }
}

impl AlarmClock for Clock
{
    fn quiet(&mut self) -> bool
    {
        goldfish_rtc::quiet(self)
    }

    fn arm(&mut self, delay_ms: u64) -> bool
    {
        goldfish_rtc::arm(self, delay_ms)
    }
}

// ── Service loop ───────────────────────────────────────────────────────────

/// The reply to an admitted read of the clock: the device's time, read now.
fn epoch_reply(clock: &mut Clock) -> IpcMessage
{
    let ns = goldfish_rtc::epoch_ns(clock);
    IpcMessage::builder(rtc_errors::SUCCESS)
        .word(0, ns / 1000)
        .build()
}

/// Serve the class. A read passes `clock`, the gate of the register page, so
/// none reaches the device while the system sleeps.
fn service_loop(service_ep: u64, ipc_buf: *mut u64, clock: &Gate<Clock>) -> !
{
    std::os::seraph::log!("ready");
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut reply = Reply::new();
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let msg = match unsafe { next_request(service_ep, &mut reply, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        reply.set(match gate(&rtc_labels::TABLE, &msg)
        {
            Ok(admitted) => match admitted.op()
            {
                rtc_labels::Op::GetEpochTime => clock.pass(epoch_reply),
            },
            Err(refused) => refused.reply(),
        });
    }
}

// ── Entry ──────────────────────────────────────────────────────────────────

fn main() -> !
{
    std::os::seraph::log::register_name(b"goldfish-rtc");
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned, stricter than u64"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    let Some((mmio_cap, device)) = bootstrap(info.creator_endpoint, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "no one-page register range delivered");
        syscall::thread_exit();
    };

    // Reserve one page of VA for the MMIO mapping. The reservation
    // lives for the driver process's lifetime; ReservedRange has no
    // Drop impl, so falling out of scope is a no-op.
    let Ok(range) = reserve_pages(1)
    else
    {
        std::os::seraph::log!(error: "register page reserve_pages failed");
        syscall::thread_exit();
    };
    let base_va = range.va_start();

    // SAFETY: `range` is a fresh one-page reservation from the per-process
    // arena, owned for the process's lifetime, and `bootstrap` admits only a
    // page-aligned range of at most one page, whose cap devmgr carves to the
    // page end, so the whole-region mapping stays inside it: VA no Rust
    // object or IPC page occupies. `Clock` reaches the mapping only
    // through raw volatile accesses, never a reference, and the reservation
    // stays held for the process's lifetime (`mmio_map` § Safety).
    let mapped =
        unsafe { std::os::seraph::mmio_map_funded(info.self_aspace, mmio_cap, base_va, 1) };
    if let Err(e) = mapped
    {
        std::os::seraph::log!(error: "register page mmio_map failed, err={e}");
        syscall::thread_exit();
    }

    let clock = Arc::new(Gate::new(Clock { base_va }));
    let sleep = Alarm::new(WakeLine::bind(device.wired));
    let control = Control::new(Arc::clone(&clock), sleep);
    if let Err(e) = driver_power::start(device.endpoints.control, control)
    {
        std::os::seraph::log!(error: "power thread not started, {e}");
        driver_power::setup_failed();
    }

    // SAFETY: ipc_buf is the registered IPC buffer page.
    if let Err(e) = unsafe { ipc::report_driver_ready(device.endpoints.devmgr_query, ipc_buf) }
    {
        std::os::seraph::log!(error: "DRIVER_READY failed, {e}");
        driver_power::setup_failed();
    }
    service_loop(device.endpoints.service, ipc_buf, &clock);
}
