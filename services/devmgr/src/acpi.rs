// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/acpi.rs

//! acpid's requests (services/acpid/README.md § Region grants and § Checks).
//!
//! `QUERY_ACPI_RESOURCES` of a fixed register block is answered on the registry
//! worker that receives it, from the FADT alone ([`query_block`]). Every other
//! request here runs on the control thread, which owns the device records, the
//! apertures, the interrupt lines and the configuration space. The
//! `QUERY_ACPI_RESOURCES` of the SCI and of a Generic Event Device's interrupt,
//! whose lines it holds, are among them, and those of `RESET_REG` and the sleep
//! registers, whose memory page it keeps beside the region grants
//! (`AcpiService::memory_cap`), since one page can hold them and an operation
//! region. The worker posts the request as a [`Job`], signals the control
//! thread, and replies with what it hands back, so a region grant, a
//! configuration access or a push is decided against records no bind changes
//! meanwhile, with no lock beyond the ones devmgr already has. A request waits
//! while the control thread runs a pass and its settle, and holds its worker,
//! so the registry admits a bounded number of them ([`firmware::waits`]), and
//! the control thread takes a bounded number in one turn ([`firmware::turn`]).
//!
//! A job runs to its end whatever happens to acpid: a reply that fails
//! deletes only the copy it carried, and a memory grant stays kept for a
//! restarted acpid ([`firmware::acpid::Grants`]).
//!
//! An `ACPI_HOTPLUG` job is the one the control thread does not answer
//! here: it is handed to the hotplug slots ([`crate::hotplug::Hotplug::post_acpi`]),
//! whose add or removal job replies when it ends.

use std::sync::mpsc;

use firmware::acpid::{
    Address, ConfigAccess, ConfigError, ConfigOp, Disagreement, Grants, HostBus, Osc, PageUse,
    PrtMode, Push, Range, Space,
};
use firmware::acpid_request::Request;
use firmware::event_lines::{EventLines, Interrupt};
use firmware::resource::CarveError;
use firmware::turn::{ACPI_JOBS, Turn};
use firmware_tables::fadt::{FadtBlock, FixedRegister, ResetRegister, SleepRegister};
use ipc::IpcMessage;
use ipc::devmgr_errors as errors;
use ipc::devmgr_labels as labels;

use crate::caps::{DevmgrCaps, Firmware};
use crate::hotplug::Hotplug;
use crate::sleep::Devices;
use crate::{IrqRangeAllocator, arch, bind, tables};

/// The data words of the longest reply, `QUERY_HOST_BRIDGE`'s.
const REPLY_WORDS: usize = 9;

/// What the control thread hands back for a worker to reply with.
pub struct Reply
{
    label: u64,
    words: [u64; REPLY_WORDS],
    count: usize,
    cap: Option<u64>,
}

impl Reply
{
    /// A reply of `label` with no data and no cap.
    pub(crate) fn status(label: u64) -> Self
    {
        Self {
            label,
            words: [0; REPLY_WORDS],
            count: 0,
            cap: None,
        }
    }

    /// A `SUCCESS` reply of `words`.
    pub(crate) fn success(words: &[u64]) -> Self
    {
        let mut reply = Self::status(errors::SUCCESS);
        for (slot, &word) in reply.words.iter_mut().zip(words)
        {
            *slot = word;
            reply.count = reply.count.saturating_add(1);
        }
        reply
    }

    /// A `SUCCESS` reply granting `cap` over `range`: its base and length.
    fn granted(range: &Range, cap: u64) -> Self
    {
        let mut reply = Self::success(&[range.base, range.len()]);
        reply.cap = Some(cap);
        reply
    }
}

/// A request posted to the control thread and the channel its reply goes
/// back on: one of acpid's, or a step of the device phase ([`crate::sleep`]).
pub struct Job<R = Request>
{
    pub(crate) request: R,
    pub(crate) reply: mpsc::SyncSender<Reply>,
}

/// The worker's end of the control thread's job channel.
pub type Jobs<R = Request> = mpsc::Sender<Job<R>>;

/// Post `request` to the control thread through `jobs`, wake it with `signal`,
/// wait for its reply, and leave that in `reply`: the caller holds a place
/// among the requests that wait ([`firmware::waits::Waits`]). A reply that is
/// not delivered deletes the cap it carried, a copy of what devmgr keeps.
/// Replies `INVALID_REQUEST` when the control thread cannot take the job.
pub fn run_on_control<R>(
    jobs: &Jobs<R>,
    signal: impl FnOnce(),
    request: R,
    reply: &mut ipc::serve::Reply,
)
{
    let (reply_tx, reply_rx) = mpsc::sync_channel(1);
    if jobs
        .send(Job {
            request,
            reply: reply_tx,
        })
        .is_err()
    {
        reply.set_status(errors::INVALID_REQUEST);
        return;
    }
    signal();
    let Ok(answer) = reply_rx.recv()
    else
    {
        reply.set_status(errors::INVALID_REQUEST);
        return;
    };
    let mut message = IpcMessage::builder(answer.label);
    for (i, &word) in answer.words.iter().take(answer.count).enumerate()
    {
        message = message.word(i, word);
    }
    if let Some(cap) = answer.cap
    {
        message = message.cap(cap);
    }
    reply.set_or_delete_caps(message.build());
}

/// `QUERY_ACPI_RESOURCES` of a fixed register block, which the registry
/// worker answers: reply with a narrow `IoPort` over the FADT's `block`, its
/// first port, its port count, the value the FADT gives with it and its
/// space, the I/O space.
pub fn query_block(firmware: &Firmware, block: FadtBlock, reply: &mut ipc::serve::Reply)
{
    let Some((cap, io)) = arch::current::acpi_io_block(firmware, block)
    else
    {
        reply.set_status(errors::NO_DEVICE);
        return;
    };
    let answer = IpcMessage::builder(errors::SUCCESS)
        .word(0, u64::from(io.port))
        .word(1, u64::from(io.count))
        .word(2, u64::from(io.value))
        .word(3, labels::ACPI_SPACE_IO)
        .cap(cap)
        .build();
    reply.set_or_delete_caps(answer);
}

/// The ranges the kernel owns: the register window of each interrupt
/// controller the MADT describes, rounded out to pages, and the ports of
/// [`arch::current::kernel_ports`].
fn kernel_ranges(firmware: &Firmware) -> Vec<Range>
{
    let windows = tables::locate_table_by_sig(firmware, *b"APIC")
        .and_then(|madt| {
            tables::with_acpi_table(firmware, madt, |bytes| {
                firmware::acpi::madt_interrupt_controllers(bytes).map(Iterator::collect::<Vec<_>>)
            })
        })
        .unwrap_or_default();
    windows
        .into_iter()
        .filter_map(|(base, len)| firmware::acpid::grant_range(Space::Memory, base, len))
        .chain(arch::current::kernel_ports())
        .collect()
}

/// The interrupts of the Generic Event Devices of the machine's definition
/// blocks; none, logged, when no memory holds their list. A block that cannot
/// be read gives none, which the platform enumeration logs.
fn event_lines(firmware: &Firmware) -> EventLines
{
    let mut lines = EventLines::new();
    for block in tables::platform_tables(firmware).definition_blocks
    {
        let walked = tables::with_acpi_table(firmware, block, |bytes| Some(lines.walk(bytes)));
        if matches!(walked, Some(Err(_)))
        {
            std::os::seraph::log!(
                warn: "event device interrupts not held, no memory for their list"
            );
            return EventLines::new();
        }
    }
    lines
}

/// The control thread's side of acpid: the job channel's receiving end and
/// the state its requests are decided against.
pub struct AcpiService
{
    jobs: mpsc::Receiver<Job>,
    grants: Grants<u64>,
    bridges: firmware::acpid::Bridges,
    /// The apertures devmgr was given at boot, `(base, end)`, before any
    /// carve: the memory a bridge's BARs must lie in.
    boot_apertures: Vec<(u64, u64)>,
    /// The interrupt controllers the MADT describes and the ports the kernel
    /// owns, which no grant reaches.
    kernel: Vec<Range>,
    /// The FACS, which no grant reaches.
    facs: Option<Range>,
    /// The FADT's `SCI_INT`, `None` when it names no SCI
    /// (`firmware_tables::fadt::fadt_sci_int`).
    sci_int: Option<u16>,
    /// Whether devmgr has served acpid the SCI in this boot, so a later
    /// request comes from a restarted acpid.
    sci_served: bool,
    /// The interrupts of the Generic Event Devices the DSDT and the SSDTs
    /// describe: the ones acpid is served.
    event_lines: EventLines,
    /// The FADT's `SLEEP_CONTROL_REG` and `SLEEP_STATUS_REG`, `None` each
    /// when the FADT is not hardware-reduced or names no usable register
    /// (`firmware_tables::fadt::fadt_sleep_register`).
    sleep: [Option<FixedRegister>; 2],
    /// The FADT's `RESET_REG` and `RESET_VALUE`, `None` when it names no
    /// usable one (`firmware_tables::fadt::fadt_reset_register`).
    reset: Option<ResetRegister>,
}

impl AcpiService
{
    /// The service over `jobs`, made before devmgr carves anything from
    /// `caps`, so it records the apertures as init gave them. Logs where the
    /// FADT places the FACS, and whether an ACPI region devmgr holds covers
    /// it.
    pub fn new(caps: &DevmgrCaps, jobs: mpsc::Receiver<Job>) -> Self
    {
        let firmware: &Firmware = &caps.firmware;
        let boot_apertures = caps
            .apertures
            .spans()
            .iter()
            .map(|span| (span.base, span.end))
            .collect();
        let facs_phys = tables::locate_table_by_sig(firmware, *b"FACP").and_then(|fadt| {
            tables::with_acpi_table(firmware, fadt, firmware_tables::fadt::fadt_facs_phys)
        });
        let sci_int = tables::locate_table_by_sig(firmware, *b"FACP").and_then(|fadt| {
            tables::with_acpi_table(firmware, fadt, firmware_tables::fadt::fadt_sci_int)
        });
        let sleep = [SleepRegister::Control, SleepRegister::Status].map(|register| {
            tables::locate_table_by_sig(firmware, *b"FACP").and_then(|fadt| {
                tables::with_acpi_table(firmware, fadt, |bytes| {
                    firmware_tables::fadt::fadt_sleep_register(bytes, register)
                })
            })
        });
        let reset = tables::locate_table_by_sig(firmware, *b"FACP").and_then(|fadt| {
            tables::with_acpi_table(firmware, fadt, firmware_tables::fadt::fadt_reset_register)
        });
        let facs = facs_phys.and_then(|base| {
            firmware::acpid::grant_range(Space::Memory, base, firmware_tables::fadt::FACS_MIN_LEN)
        });
        match facs_phys
        {
            Some(base) => std::os::seraph::log!(
                debug: "FACS at {:#x}: {}",
                base,
                if tables::acpi_region_holds(firmware, base)
                {
                    "in a held ACPI region"
                }
                else
                {
                    "outside every held ACPI region"
                }
            ),
            None => std::os::seraph::log!(debug: "FACS: none named by the FADT"),
        }
        Self {
            jobs,
            grants: Grants::new(),
            bridges: firmware::acpid::Bridges::new(),
            boot_apertures,
            kernel: kernel_ranges(firmware),
            facs,
            sci_int,
            sci_served: false,
            event_lines: event_lines(firmware),
            sleep,
            reset,
        }
    }

    /// The host bridges acpid has reported: their bus windows, `_PRT`
    /// entries and `_OSC` results.
    pub const fn bridges(&self) -> &firmware::acpid::Bridges
    {
        &self.bridges
    }

    /// The apertures devmgr was given at boot, each `(base, end)`, before
    /// any carve.
    pub fn boot_apertures(&self) -> &[(u64, u64)]
    {
        &self.boot_apertures
    }

    /// Run the jobs posted, at most [`ACPI_JOBS`], each to its end, handing
    /// its reply back. A reply the worker can no longer take has its cap
    /// deleted. An `ACPI_HOTPLUG` job is posted to `hotplug` instead, whose
    /// job replies ([`Hotplug::post_acpi`]). Returns whether more can be
    /// posted, so the control loop goes round without waiting.
    ///
    /// During a system sleep's device phase, which `devices` says, a request
    /// it does not allow is refused `BUSY`: a slot's job, which binds or
    /// withdraws, throughout; and the SCI and an event device's line, whose
    /// remapping entry the IOMMU driver writes, while no unit may be called.
    pub fn run(
        &mut self,
        records: &bind::Records,
        caps: &mut DevmgrCaps,
        irq_range: &mut IrqRangeAllocator,
        hotplug: &Hotplug,
        devices: Devices,
    ) -> bool
    {
        let mut turn = Turn::new(ACPI_JOBS);
        while let Some(Job { request, reply }) = turn.next(|| self.jobs.try_recv().ok())
        {
            if (devices != Devices::Running && matches!(request, Request::Hotplug { .. }))
                || (devices == Devices::Asleep
                    && matches!(request, Request::Sci | Request::EventLine(_)))
            {
                let _ = reply.send(Reply::status(errors::BUSY));
                continue;
            }
            if let Request::Hotplug { event, port } = request
            {
                hotplug.post_acpi(event, port, reply);
                continue;
            }
            let answer = self.answer(request, records, caps, irq_range);
            if let Err(mpsc::SendError(reply)) = reply.send(answer)
                && let Some(cap) = reply.cap
            {
                let _ = syscall::cap_delete(cap);
            }
        }
        turn.spent()
    }

    fn answer(
        &mut self,
        request: Request,
        records: &bind::Records,
        caps: &mut DevmgrCaps,
        irq_range: &mut IrqRangeAllocator,
    ) -> Reply
    {
        match request
        {
            Request::Region { space, base, len } => self.region(space, base, len, records, caps),
            Request::Config {
                op,
                function,
                offset,
                width,
                value,
            } => config(op, function, offset, width, value, records, caps),
            Request::Osc {
                segment,
                bus,
                osc,
                asked,
            } => host_bus(caps, segment, bus).map_or_else(Reply::status, |host| {
                self.osc(host, (segment, bus), osc, asked)
            }),
            Request::Windows {
                segment,
                bus,
                windows,
            } =>
            {
                let host = match host_bus(caps, segment, bus)
                {
                    Ok(host) => host,
                    Err(status) => return Reply::status(status),
                };
                let pushed = self.bridges.push_windows(
                    host,
                    windows,
                    records.live_pci(),
                    &self.boot_apertures,
                );
                let covered = |b: &firmware::acpid::Bridges| {
                    b.find(segment, bus)
                        .and_then(|b| b.windows.as_ref())
                        .map(|h| h.covered)
                };
                self.pushed("_CRS windows", segment, bus, pushed, covered)
            }
            Request::Prt {
                segment,
                bus,
                bridge,
                mode,
                table,
            } =>
            {
                let Some(rule) = arch::current::prt_rule(mode)
                else
                {
                    return Reply::status(errors::INVALID_REQUEST);
                };
                let host = match host_bus(caps, segment, bus)
                {
                    Ok(host) => host,
                    Err(status) => return Reply::status(status),
                };
                // Checked against the line a function has from its records
                // alone (its Interrupt Line, or on riscv64 the firmware's
                // static root routes), never one routed by a table acpid
                // pushed: no bridge's tables.
                let unrouted = firmware::acpid::Bridges::new();
                let all = records.pci.devices();
                let pushed = self.bridges.push_prt(
                    host,
                    bridge,
                    mode,
                    &table,
                    rule,
                    all,
                    records.live_pci(),
                    |f| bind::device_gsi(f, all, &unrouted),
                );
                let covered = |b: &firmware::acpid::Bridges| {
                    let held = match bridge
                    {
                        None => b.find(segment, bus)?.prt(mode),
                        Some(at) => b.routes_of(at)?.prt(mode),
                    };
                    held.as_ref().map(|h| h.covered)
                };
                self.pushed(&prt_name(mode, bridge), segment, bus, pushed, covered)
            }
            Request::HostBridge { ordinal } => self.host_bridge(ordinal),
            Request::Sci => self.sci(irq_range),
            Request::EventLine(interrupt) => self.event_line(interrupt, irq_range),
            Request::Sleep(register) => self.sleep_register(register, records, caps),
            Request::Reset => self.reset_register(records, caps),
            // `run` posts it to the hotplug slots.
            Request::Hotplug { .. } => Reply::status(errors::INVALID_REQUEST),
        }
    }

    /// `QUERY_ACPI_RESOURCES` of `ACPI_SCI`: a derivation of the SCI's line,
    /// held for the boot like a PCI device's (`IrqRangeAllocator::line_cap`),
    /// so a restarted acpid gets a new one on the same line; its GSI, its
    /// mode, and whether an earlier acpid of this boot was served it. The
    /// `SCI_INT` maps through the MADT's overrides to its GSI.
    fn sci(&mut self, irq_range: &mut IrqRangeAllocator) -> Reply
    {
        let Some(sci_int) = self.sci_int
        else
        {
            return Reply::status(errors::NO_DEVICE);
        };
        let gsi = firmware::acpi::sci_gsi(irq_range.overrides.iter().copied(), sci_int);
        let mode = irq_range.line_mode(gsi);
        match irq_range.line_cap(gsi, mode)
        {
            Ok(cap) =>
            {
                let restarted = u64::from(self.sci_served);
                self.sci_served = true;
                let mut reply = Reply::success(&[u64::from(gsi), mode, restarted]);
                reply.cap = Some(cap);
                reply
            }
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "SCI not served, sci_int={sci_int} gsi={gsi} err={e:?}"
                );
                Reply::status(errors::NO_DEVICE)
            }
        }
    }

    /// `QUERY_ACPI_RESOURCES` of `ACPI_EVENT_LINE`: a derivation of the line of
    /// an event device's `interrupt`, held for the boot like the SCI's; its
    /// GSI and its mode, both by devmgr's own reading of the tables
    /// ([`EventLines::resolve`]). `REFUSED` for an interrupt that reading does
    /// not give one line in one mode. A line carved for one device alone, or
    /// routed in another mode, is not served.
    fn event_line(&self, interrupt: Interrupt, irq_range: &mut IrqRangeAllocator) -> Reply
    {
        let Interrupt { number, isa } = interrupt;
        let Some((gsi, mode)) = self.event_lines.resolve(interrupt, |i, mode| {
            arch::current::platform_line(irq_range, i.number, mode, i.isa)
        })
        else
        {
            std::os::seraph::log!(
                warn: "event device interrupt refused, not one line of the tables: number={number} \
                       isa={isa}"
            );
            return Reply::status(errors::REFUSED);
        };
        match irq_range.line_cap(gsi, mode)
        {
            Ok(cap) =>
            {
                let mut reply = Reply::success(&[u64::from(gsi), mode]);
                reply.cap = Some(cap);
                reply
            }
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "event device interrupt not served, number={number} isa={isa} gsi={gsi} \
                           err={e:?}"
                );
                Reply::status(errors::NO_DEVICE)
            }
        }
    }

    /// `QUERY_ACPI_RESOURCES` of a sleep register, checked as a region grant
    /// is ([`Self::checked_register`]).
    fn sleep_register(
        &mut self,
        register: SleepRegister,
        records: &bind::Records,
        caps: &mut DevmgrCaps,
    ) -> Reply
    {
        let [control, status] = self.sleep;
        let (fixed, name) = match register
        {
            SleepRegister::Control => (control, "SLEEP_CONTROL_REG"),
            SleepRegister::Status => (status, "SLEEP_STATUS_REG"),
        };
        fixed.map_or_else(
            || Reply::status(errors::NO_DEVICE),
            |fixed| self.checked_register(fixed, 0, name, records, caps),
        )
    }

    /// `QUERY_ACPI_RESOURCES` of `RESET_REG`. A memory register is checked as
    /// a region grant is ([`Self::checked_register`]): its cap reaches the
    /// whole page that holds it. A port is served as the other fixed blocks
    /// are, unchecked: its cap reaches that port alone, and a PC chipset's
    /// `RESET_REG`, port 0xCF9, lies among the configuration-mechanism ports
    /// a region grant is refused. Both replies carry `RESET_VALUE`.
    fn reset_register(&mut self, records: &bind::Records, caps: &mut DevmgrCaps) -> Reply
    {
        let Some(ResetRegister { register, value }) = self.reset
        else
        {
            return Reply::status(errors::NO_DEVICE);
        };
        if register.space == Space::Memory
        {
            return self.checked_register(register, value, "RESET_REG", records, caps);
        }
        let Some(cap) = u16::try_from(register.address)
            .ok()
            .and_then(|port| arch::current::carve_io_ports(caps, port, 1))
        else
        {
            std::os::seraph::log!(
                warn: "acpid: RESET_REG port {:#x} not served",
                register.address
            );
            return Reply::status(errors::NO_DEVICE);
        };
        register_reply(register, value, cap)
    }

    /// A byte register of the FADT, `name`, with `value` the FADT gives with
    /// it: its range, the port or the page that holds it, refused, logged, as
    /// a region grant is refused ([`Self::refusal`]); then an `IoPort` over
    /// the port, or the kept grant of the page ([`Self::memory_cap`]), with
    /// the register's address, its byte count, `value`, and its space.
    fn checked_register(
        &mut self,
        register: FixedRegister,
        value: u8,
        name: &str,
        records: &bind::Records,
        caps: &mut DevmgrCaps,
    ) -> Reply
    {
        let FixedRegister { space, address } = register;
        let Some(range) = firmware::acpid::request_range(space, address, 1)
        else
        {
            return Reply::status(errors::NO_DEVICE);
        };
        if self.refusal(&range, records)
        {
            return Reply::status(errors::REFUSED);
        }
        let cap = match space
        {
            Space::Io => u16::try_from(address)
                .ok()
                .and_then(|port| arch::current::carve_io_ports(caps, port, 1))
                .ok_or(errors::NO_DEVICE),
            // A page no aperture covers, and a failed carve or derivation,
            // are each a register devmgr cannot serve: `NO_DEVICE`, as the
            // label gives it, where `ACPI_REGION_GRANT` replies `memory_cap`'s
            // own statuses.
            Space::Memory => self
                .memory_cap(&range, PageUse::Register, caps)
                .map(|(_, cap)| cap)
                .map_err(|_| errors::NO_DEVICE),
        };
        match cap
        {
            Ok(cap) => register_reply(register, value, cap),
            Err(status) =>
            {
                std::os::seraph::log!(warn: "acpid: {name} {space:?} {address:#x} not served");
                Reply::status(status)
            }
        }
    }

    /// Whether a holder overlaps `range`: a device record's resource, a
    /// range the kernel owns, the configuration-mechanism ports or the FACS
    /// (`firmware::acpid::region_refusal`). A refusal is logged.
    fn refusal(&self, range: &Range, records: &bind::Records) -> bool
    {
        let Some(refusal) = firmware::acpid::region_refusal(
            range,
            records.resource_ranges(),
            &self.kernel,
            self.facs,
        )
        else
        {
            return false;
        };
        std::os::seraph::log!(
            warn: "acpid: region {:?} {:#x}..{:#x} refused, overlaps {:?} {:#x}..{:#x}",
            range.space,
            range.base,
            range.end,
            refusal.holder,
            refusal.range.base,
            refusal.range.end
        );
        true
    }

    /// `ACPI_REGION_GRANT`: refuse a range a holder overlaps; grant ports
    /// from devmgr's `IoPort`; grant a memory page from the kept grant of
    /// it, else carve it from the apertures and keep it.
    fn region(
        &mut self,
        space: Space,
        base: u64,
        len: u64,
        records: &bind::Records,
        caps: &mut DevmgrCaps,
    ) -> Reply
    {
        let Some(range) = firmware::acpid::request_range(space, base, len)
        else
        {
            return Reply::status(errors::INVALID_REQUEST);
        };
        if self.refusal(&range, records)
        {
            return Reply::status(errors::REFUSED);
        }
        match space
        {
            Space::Io =>
            {
                let cap = u16::try_from(range.base)
                    .ok()
                    .zip(u16::try_from(range.len()).ok())
                    .and_then(|(port, count)| arch::current::carve_io_ports(caps, port, count));
                cap.map_or_else(
                    || Reply::status(errors::INVALID_REQUEST),
                    |cap| Reply::granted(&range, cap),
                )
            }
            Space::Memory => self
                .memory_cap(&range, PageUse::Region, caps)
                .map_or_else(Reply::status, |(kept, cap)| Reply::granted(&kept, cap)),
        }
    }

    /// A cap over `range`, one page, and the range of the grant it is over:
    /// a derivation of the kept grant of it, or of the cap newly carved and
    /// kept for it. Grants are kept a page at a
    /// time, so a page is either kept whole or not carved at all, and a
    /// region grant and a sleep register in the same page share its keep.
    /// The status to reply otherwise: `OUT_OF_RESOURCES`, logged, when
    /// devmgr keeps no further page for `page` ([`Grants::room`]); `REFUSED`,
    /// logged, when no aperture devmgr holds covers the page; else
    /// `INVALID_REQUEST`.
    fn memory_cap(
        &mut self,
        range: &Range,
        page: PageUse,
        caps: &mut DevmgrCaps,
    ) -> Result<(Range, u64), u64>
    {
        let derive = |kept: Range, cap: u64| {
            syscall::cap_derive(cap, syscall::RIGHTS_ALL)
                .map(|copy| (kept, copy))
                .map_err(|_| errors::INVALID_REQUEST)
        };
        if let Some((kept, cap)) = self.grants.within(range)
        {
            return derive(kept, cap);
        }
        // Before the carve, which takes the page from the aperture for good.
        let room = self
            .grants
            .room(page, crate::headroom::hold)
            .map_err(|why| {
                std::os::seraph::log!(
                    warn: "acpid: memory {:#x}..{:#x} refused, not kept: {:?}",
                    range.base,
                    range.end,
                    why
                );
                errors::OUT_OF_RESOURCES
            })?;
        match crate::carve_aperture(caps, range.base, range.len())
        {
            Ok(cap) =>
            {
                room.keep(*range, cap);
                derive(*range, cap)
            }
            Err(CarveError::NotCovered) =>
            {
                std::os::seraph::log!(
                    warn: "acpid: memory {:#x}..{:#x} refused, no aperture covers it",
                    range.base,
                    range.end
                );
                Err(errors::REFUSED)
            }
            Err(_) => Err(errors::INVALID_REQUEST),
        }
    }

    /// `OSC_RESULT`: keep the bridge's first result, log a differing later
    /// one. `host` is the bridge at `(segment, bus)`.
    fn osc(&mut self, host: HostBus, (segment, bus): (u16, u8), osc: Osc, asked: u32) -> Reply
    {
        match self.bridges.push_osc(host, osc)
        {
            Some(Push::Kept) if osc.evaluated => std::os::seraph::log!(
                debug: "acpid: bridge {}:{} _OSC control={:#x} asked={:#x} status={:#x}",
                segment,
                bus,
                osc.control,
                asked,
                osc.status
            ),
            Some(Push::Kept) => std::os::seraph::log!(
                debug: "acpid: bridge {}:{}: no native control, _OSC absent or failed",
                segment,
                bus
            ),
            Some(Push::Differs) => std::os::seraph::log!(
                warn: "acpid: bridge {}:{} _OSC result differs from the first, first kept",
                segment,
                bus
            ),
            Some(Push::Same | Push::Refused(_)) =>
            {}
            None => return unrecorded(segment, bus),
        }
        Reply::status(errors::SUCCESS)
    }

    /// The reply to a checked push of `what`, logged: `SUCCESS` when devmgr
    /// holds the bridge's value, `REFUSED` when it failed the check.
    fn pushed(
        &self,
        what: &str,
        segment: u16,
        bus: u8,
        pushed: Option<Push>,
        covered: impl Fn(&firmware::acpid::Bridges) -> Option<u64>,
    ) -> Reply
    {
        match pushed
        {
            Some(Push::Kept) =>
            {
                let checked = covered(&self.bridges).unwrap_or(0);
                std::os::seraph::log!(
                    debug: "acpid: bridge {}:{} {} agree with {} boot functions",
                    segment,
                    bus,
                    what,
                    checked
                );
                Reply::status(errors::SUCCESS)
            }
            Some(Push::Same) => Reply::status(errors::SUCCESS),
            Some(Push::Differs) =>
            {
                std::os::seraph::log!(
                    warn: "acpid: bridge {}:{} {} differ from the first, first kept",
                    segment,
                    bus,
                    what
                );
                Reply::status(errors::SUCCESS)
            }
            Some(Push::Refused(why)) =>
            {
                log_disagreement(what, segment, bus, why);
                Reply::status(errors::REFUSED)
            }
            None => unrecorded(segment, bus),
        }
    }

    /// `QUERY_HOST_BRIDGE`: what devmgr holds for the bridge at `ordinal`.
    fn host_bridge(&self, ordinal: u64) -> Reply
    {
        let bridge = usize::try_from(ordinal)
            .ok()
            .and_then(|o| self.bridges.get(o));
        let Some(bridge) = bridge
        else
        {
            return Reply::status(errors::NO_DEVICE);
        };
        let osc = bridge.osc.filter(|o| o.evaluated);
        Reply::success(&[
            u64::from(bridge.segment),
            u64::from(bridge.bus),
            u64::from(osc.is_some()),
            osc.map_or(0, |o| u64::from(o.status)),
            osc.map_or(0, |o| u64::from(o.control)),
            u64::from(bridge.routes.is_some()),
            bridge.routes.as_ref().map_or(0, |h| h.covered),
            u64::from(bridge.windows.is_some()),
            bridge.windows.as_ref().map_or(0, |h| h.covered),
        ])
    }
}

/// The host bridge acpid names on `bus` of `segment`; the status to reply,
/// `REFUSED`, logged, when no ECAM window devmgr scanned decodes it, so no
/// device record can lie below the bridge.
fn host_bus(caps: &DevmgrCaps, segment: u16, bus: u8) -> Result<HostBus, u64>
{
    HostBus::decoded(&caps.ecam_windows, segment, bus).ok_or_else(|| {
        std::os::seraph::log!(
            warn: "acpid: bridge {}:{} refused, no ECAM window decodes its bus",
            segment,
            bus
        );
        errors::REFUSED
    })
}

/// What devmgr's log calls the `_PRT` of `mode` acpid pushed: the host
/// bridge's own when `bridge` is `None`, else that of the PCI-to-PCI bridge
/// there.
fn prt_name(mode: PrtMode, bridge: Option<Address>) -> String
{
    let what = match mode
    {
        PrtMode::Routes => "_PRT routes",
        PrtMode::PicMode => "PIC-mode _PRT routes",
    };
    bridge.map_or_else(
        || what.to_owned(),
        |(_, b, d, f)| format!("{what} of its PCI-to-PCI bridge {b}:{d}.{f}"),
    )
}

/// The reply to a push for a bridge devmgr cannot record, logged: it holds
/// `firmware::acpid::MAX_HOST_BRIDGES`, or its memory is short.
fn unrecorded(segment: u16, bus: u8) -> Reply
{
    std::os::seraph::log!(warn: "acpid: no room to record bridge {}:{}", segment, bus);
    Reply::status(errors::OUT_OF_RESOURCES)
}

/// The `SUCCESS` reply serving byte register `register` through `cap`: its
/// address, its byte count, `value`, and its space.
fn register_reply(register: FixedRegister, value: u8, cap: u64) -> Reply
{
    let space = match register.space
    {
        Space::Io => labels::ACPI_SPACE_IO,
        Space::Memory => labels::ACPI_SPACE_MEMORY,
    };
    let mut reply = Reply::success(&[register.address, 1, u64::from(value), space]);
    reply.cap = Some(cap);
    reply
}

/// `ACPI_PCI_CONFIG`: make the access `firmware::acpid::config_access`
/// allows, refusing, logged, a write it does not, or one that reaches a
/// capability acpid may not write (`firmware::config_guard`).
fn config(
    op: ConfigOp,
    function: Address,
    offset: u64,
    width: u64,
    value: u64,
    records: &bind::Records,
    caps: &mut DevmgrCaps,
) -> Reply
{
    let state = records.pci_state_at(function);
    let refused = |why: core::fmt::Arguments<'_>| {
        let (segment, bus, dev, func) = function;
        std::os::seraph::log!(
            warn: "acpid: configuration write at {:#x} of {}:{}:{}.{} refused, {}",
            offset,
            segment,
            bus,
            dev,
            func,
            why
        );
        Reply::status(errors::REFUSED)
    };
    match firmware::acpid::config_access(op, offset, width, state)
    {
        Err(ConfigError::Invalid) => Reply::status(errors::INVALID_REQUEST),
        Err(ConfigError::Refused) => refused(format_args!("record={state:?}")),
        Ok(ConfigAccess::AllOnes) => Reply::success(&[firmware::acpid::all_ones(width)]),
        Ok(ConfigAccess::Access) =>
        {
            let write = (op == ConfigOp::Write).then_some(value);
            let done = u16::try_from(offset)
                .ok()
                .zip(u16::try_from(width).ok())
                .map(|(offset, width)| {
                    bind::acpi_config_access(caps, function, offset, width, write)
                });
            match done
            {
                Some(bind::ConfigDone::Value(read)) => Reply::success(&[read]),
                Some(bind::ConfigDone::Reserved) => refused(format_args!("reserved capability")),
                Some(bind::ConfigDone::Unreached) | None => Reply::status(errors::INVALID_REQUEST),
            }
        }
    }
}

/// Log why devmgr refused a bridge's push of `what`: the bridge then lacks
/// it for the boot, until a later push passes.
fn log_disagreement(what: &str, segment: u16, bus: u8, why: Disagreement)
{
    std::os::seraph::log!(
        warn: "acpid: bridge {}:{} {} refused, not held: {:?}",
        segment,
        bus,
        what,
        why
    );
}
