// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/cmos/src/main.rs

//! Seraph x86-64 CMOS / MC146818-compatible RTC driver.
//!
//! Bound by devmgr to the ACPI namespace device whose `_HID` or a `_CID` is
//! `PNP0B00`, `PNP0B01` or `PNP0B02`, it receives the resource list
//! (`driver_binding::resources`): an `IoPort` cap on the range the device's `_CRS` names, which holds the CMOS
//! index/data ports `0x70`–`0x71`, a RECV cap on the driver's service
//! endpoint, and its devmgr query cap. It reads the indices of
//! the century register and the alarm's date registers, which devmgr attaches
//! to the record from the FADT, with `QUERY_DEVICE_INFO`. Once its ports are bound it reports ready
//! (`devmgr_labels::DRIVER_READY`) on the query cap, immediately before its
//! service loop: devmgr serves the driver's endpoint only after that report.
//! Implements the one-label RTC driver contract
//! ([`rtc_labels::RTC_GET_EPOCH_TIME`]) by re-reading hardware on
//! every request.
//!
//! It is kept through a system sleep. At devmgr's `SUSPEND` it leaves the clock
//! raising no interrupt but the alarm it sets for a timed wake.

use cmos_rtc::{Calendar, CmosRegs, CmosWrite, Named, epoch_us};
use driver_binding::resources::{self, PlatformDelivery, Resource};
use driver_power::alarm::{Alarm, AlarmClock, WakeLine};
use driver_power::{Control, Failed, Gate, Power};
use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, devmgr_labels, rtc_errors, rtc_labels};
use std::os::seraph::startup_info;
use std::sync::Arc;

// ── CMOS port and register layout (MC146818) ───────────────────────────────

const CMOS_INDEX: u16 = 0x70;
const CMOS_DATA: u16 = 0x71;

// Register numbers, the snapshot protocol and the decode live in the crate's
// library (`cmos_rtc`).

// ── Declaration ────────────────────────────────────────────────────────────

// What devmgr binds this driver to and how it starts it
// (docs/driver-binding.md § Driver Declarations): every ACPI identifier of a
// CMOS-compatible RTC, as `_HID` or `_CID`, the set devmgr attaches the
// FADT's register indices to.
driver_binding::driver_declaration!(driver_binding::decl::Declaration {
    name: "cmos-rtc",
    class: Some("rtc"),
    matches: &[
        driver_binding::decl::Match::AcpiHid("PNP0B00"),
        driver_binding::decl::Match::AcpiHid("PNP0B01"),
        driver_binding::decl::Match::AcpiHid("PNP0B02"),
        driver_binding::decl::Match::AcpiCid("PNP0B00"),
        driver_binding::decl::Match::AcpiCid("PNP0B01"),
        driver_binding::decl::Match::AcpiCid("PNP0B02"),
    ],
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
/// `IoPort` range, and the endpoints. `None` unless the range holds the
/// index and data ports.
fn bootstrap(creator_endpoint: u64, ipc_buf: *mut u64) -> Option<(u64, PlatformDelivery)>
{
    if creator_endpoint == 0
    {
        return None;
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let list = unsafe { resources::receive(creator_endpoint, ipc_buf) }.ok()?;
    let device = PlatformDelivery::from_list(&list)?;
    let Resource::IoPort { cap, base, count } = device.registers
    else
    {
        return None;
    };
    let covers = base <= u64::from(CMOS_INDEX) && base.checked_add(count)? > u64::from(CMOS_DATA);
    covers.then_some((cap, device))
}

/// The clock's registers that the FADT names, which devmgr attaches to the
/// RTC's record as device info (`QUERY_DEVICE_INFO`,
/// `ipc::device_info_kind::RTC_REGISTERS`): none when the record carries no
/// info, and [`Named::UNKNOWN`] when the answer cannot be read.
fn query_registers(devmgr_ep: u64, ipc_buf: *mut u64) -> Named
{
    let request = IpcMessage::new(devmgr_labels::QUERY_DEVICE_INFO);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let Ok(reply) = (unsafe { ipc::ipc_call(devmgr_ep, &request, ipc_buf) })
    else
    {
        return Named::UNKNOWN;
    };
    if reply.label != 0
    {
        return Named::NONE;
    }
    match reply.words().split_first_chunk::<4>()
    {
        Some((&[kind, version, byte_len, first], _))
            if kind == u64::from(ipc::device_info_kind::RTC_REGISTERS)
                && version == u64::from(ipc::device_info_kind::RTC_REGISTERS_VERSION) =>
        {
            Named::from_payload(byte_len, first)
        }
        _ => Named::UNKNOWN,
    }
}

// ── Port I/O ───────────────────────────────────────────────────────────────

/// # Safety
///
/// `port` must be a valid I/O port bound to the calling thread.
#[inline]
unsafe fn outb(port: u16, val: u8)
{
    // SAFETY: caller guarantees port is bound to this thread.
    unsafe {
        core::arch::asm!("out dx, al", in("dx") port, in("al") val,
            options(nomem, nostack, preserves_flags));
    }
}

/// # Safety
///
/// `port` must be a valid I/O port bound to the calling thread.
#[inline]
unsafe fn inb(port: u16) -> u8
{
    let val: u8;
    // SAFETY: caller guarantees port is bound to this thread.
    unsafe {
        core::arch::asm!("in al, dx", in("dx") port, out("al") val,
            options(nomem, nostack, preserves_flags));
    }
    val
}

/// The clock, over the CMOS index/data ports. Its gate holds it, and a thread
/// reaches it only once the ports are bound to that thread: the service thread
/// in `main`, the control thread in [`Sleep`].
struct Clock
{
    /// The registers the platform names.
    named: Named,
}

impl CmosRegs for Clock
{
    fn read(&mut self, reg: u8) -> u8
    {
        // SAFETY: CMOS_INDEX is in the IoPort range bound to this thread.
        unsafe { outb(CMOS_INDEX, reg) };
        // SAFETY: CMOS_DATA is in the IoPort range bound to this thread.
        unsafe { inb(CMOS_DATA) }
    }
}

impl CmosWrite for Clock
{
    fn write(&mut self, reg: u8, value: u8)
    {
        // SAFETY: CMOS_INDEX is in the IoPort range bound to this thread.
        unsafe { outb(CMOS_INDEX, reg) };
        // SAFETY: CMOS_DATA is in the IoPort range bound to this thread.
        unsafe { outb(CMOS_DATA, value) };
    }
}

impl AlarmClock for Clock
{
    fn quiet(&mut self) -> bool
    {
        cmos_rtc::quiet(self)
    }

    fn arm(&mut self, delay_ms: u64) -> bool
    {
        cmos_rtc::arm(self, self.named.alarm_date, delay_ms)
    }
}

// ── System sleep ───────────────────────────────────────────────────────────

/// What the clock does around a sleep, on the control thread.
struct Sleep
{
    alarm: Alarm<WakeLine>,
    /// The ports, until they are bound to the control thread.
    unbound: Option<u64>,
}

impl Sleep
{
    /// Bind the ports to this thread, which is not the one `main` bound them
    /// to.
    fn reach_ports(&mut self) -> Result<(), Failed>
    {
        let Some(ioport_cap) = self.unbound
        else
        {
            return Ok(());
        };
        if let Err(e) = bind_second_thread(ioport_cap)
        {
            std::os::seraph::log!(error: "no sleep: ioport_bind failed, err={e}");
            return Err(Failed);
        }
        self.unbound = None;
        Ok(())
    }
}

/// Bind `ioport_cap` to the calling thread. Each thread's first bind takes its
/// binding table from the driver's `CSpace` budget
/// (`syscall_abi::IOPORT_BINDING_TABLE_PAGES` pages), which its creator sized
/// for one thread's, so a bind refused with `OutOfMemory` is made again once
/// with the budget raised by the table's pages and one for the donation's own
/// bookkeeping.
fn bind_second_thread(ioport_cap: u64) -> Result<(), i64>
{
    let thread = std::os::seraph::thread::current_thread_cap();
    let bound = syscall::ioport_bind(thread, ioport_cap);
    if bound != Err(syscall_abi::SyscallError::OutOfMemory as i64)
    {
        return bound;
    }
    let pages = syscall_abi::IOPORT_BINDING_TABLE_PAGES + 1;
    std::os::seraph::object_slab_retype(pages * syscall_abi::PAGE_SIZE, |frame| {
        syscall::pool_donate(frame, startup_info().self_cspace, pages).ok()
    });
    syscall::ioport_bind(thread, ioport_cap)
}

impl Power<Clock> for Sleep
{
    fn begin(&mut self)
    {
        // Logged, and tried again at the `SUSPEND`.
        let _ = self.reach_ports();
    }

    fn suspend(&mut self, device: &mut Clock, wake_delay: Option<u64>) -> Result<bool, Failed>
    {
        self.reach_ports()?;
        self.alarm.suspend(device, wake_delay)
    }

    fn resume(&mut self, device: &mut Clock) -> Result<(), Failed>
    {
        self.reach_ports()?;
        self.alarm.resume(device)
    }
}

// ── Read ─────────────────────────────────────────────────────────────────

/// Read and decode the CMOS clock. `None` when [`cmos_rtc::snapshot`] finds no
/// consistent reading within its bounded attempts (a stuck
/// update-in-progress bit included); the caller replies `READ_FAILED`.
fn snapshot_cmos(clock: &mut Clock) -> Option<Calendar>
{
    let century_reg = clock.named.century;
    let (fields, status_b) = cmos_rtc::snapshot(clock, century_reg)?;
    Some(cmos_rtc::decode(fields, status_b))
}

// ── Service loop ───────────────────────────────────────────────────────────

/// The reply to an admitted read of the clock: the chip's time, read now.
fn epoch_reply(clock: &mut Clock) -> IpcMessage
{
    match snapshot_cmos(clock).and_then(epoch_us)
    {
        Some(us) => IpcMessage::builder(rtc_errors::SUCCESS).word(0, us).build(),
        None => IpcMessage::new(rtc_errors::READ_FAILED),
    }
}

/// Serve the class. A read passes `clock`, the clock's gate, so none reaches
/// the chip while the system sleeps.
fn service_loop(service_ep: u64, clock: &Gate<Clock>, ipc_buf: *mut u64) -> !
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
    std::os::seraph::log::register_name(b"cmos-rtc");
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    let Some((ioport_cap, device)) = bootstrap(info.creator_endpoint, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "no CMOS ports delivered");
        syscall::thread_exit();
    };

    if let Err(e) = syscall::ioport_bind(info.self_thread, ioport_cap)
    {
        std::os::seraph::log!(error: "ioport_bind failed, err={e}");
        syscall::thread_exit();
    }

    let named = query_registers(device.endpoints.devmgr_query, ipc_buf);
    let clock = Arc::new(Gate::new(Clock { named }));
    let sleep = Sleep {
        alarm: Alarm::new(WakeLine::bind(device.wired)),
        unbound: Some(ioport_cap),
    };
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
    service_loop(device.endpoints.service, &clock, ipc_buf);
}
