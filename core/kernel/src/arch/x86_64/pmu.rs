// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/pmu.rs

//! A CPU's performance counters: describe them at bring-up, program the user
//! counters' event selects, and grant ring 3 `RDPMC` through `CR4.PCE`
//! (core/kernel/docs/perfmon.md).
//!
//! Intel's architectural performance monitoring (CPUID 0AH) and AMD's core
//! counter extension, family 17h and later, are supported; the per-vendor
//! decode and encodings are `pmu::intel` and `pmu::amd`, host-tested there.
//! A configuration takes the user counters from counter 0 up, one per event,
//! so a read handle is the counter's `RDPMC` index.
//!
//! The kernel's counter drives the hardlockup detector
//! (`sched::hardlockup`): [`arm_hardlockup`] programs it to overflow after
//! the detector's period and delivers its overflow interrupt as an NMI, whose
//! handler (`idt::nmi_handler`) asks [`nmi_sources`] what the NMI carries
//! and re-arms the counter through [`rearm_hardlockup`].

#[cfg(not(test))]
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use pmu::intel::{self, CoreType, Layout, Model};
#[cfg(not(test))]
use pmu::x86::{CountWrite, KernelCounter, Overflow};
use pmu::{EventList, Info, PmuEvent, PmuMode, amd};
use syscall::{PMU_CONFIGURE_MAX, PMU_EVENT_COUNT, SyscallError};

use super::cpu::{cpuid, cpuid_subleaf};
#[cfg(not(test))]
use super::cpu::{read_cr4, read_msr, write_cr4, write_msr};
use super::vulnerability::Vendor;

/// `CR4.PCE` (bit 8): lets `RDPMC` execute at CPL > 0.
#[cfg(not(test))]
const CR4_PCE: u64 = 1 << 8;

/// The counter family a CPU has.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind
{
    /// No counters the kernel drives.
    None,
    /// Intel architectural performance monitoring, `version` 1 or later.
    Intel
    {
        version: u8
    },
    /// AMD core counters; `global_ctl` where `PerfCntrGlobalCtl` gates them.
    Amd
    {
        global_ctl: bool
    },
}

/// One CPU's counter state, in its `PerCpuData`; read and written only by
/// that CPU, with interrupts disabled.
pub struct ArchPmu
{
    /// The counter family.
    kind: Kind,
    /// The user counters: `0..user`.
    user: u8,
    /// The counters the current configuration holds: `0..configured`.
    configured: u8,
    /// Each event's encoding on an Intel CPU, by event id.
    intel: [Option<intel::Encoding>; PMU_EVENT_COUNT as usize],
}

impl ArchPmu
{
    /// No counters.
    pub const fn new() -> Self
    {
        Self {
            kind: Kind::None,
            user: 0,
            configured: 0,
            intel: [None; PMU_EVENT_COUNT as usize],
        }
    }

    /// Whether a configuration holds counters on this CPU.
    #[cfg(not(test))]
    pub const fn configured(&self) -> bool
    {
        self.configured != 0
    }
}

/// Describe this CPU's counters into `state` and leave every user counter
/// stopped at zero and enabled in the global control. `Info::NONE` for
/// another vendor, or a CPU whose CPUID reports no counter a configuration
/// can take (QEMU's TCG among them).
///
/// # Safety
/// Ring 0 on the CPU being initialised, with interrupts disabled.
pub unsafe fn init(state: &mut ArchPmu) -> Info
{
    let (max, ebx, ecx, edx) = cpuid(0);
    let model = Model::decode(cpuid(1).0);
    let info = match Vendor::from_string_registers(ebx, edx, ecx)
    {
        Vendor::Intel if max >= intel::LEAF_PERFMON => init_intel(state, max, model),
        Vendor::Amd => init_amd(state, model),
        Vendor::Intel | Vendor::Other => Info::NONE,
    };
    if info.present()
    {
        // SAFETY: ring 0 with interrupts disabled (contract); the kind and
        // the user counters were just read from CPUID.
        unsafe { reset(state, state.user) };
        // SAFETY: as above.
        unsafe { enable_global(state) };
    }
    info
}

/// [`init`] on an Intel CPU whose maximum basic leaf is `max`.
fn init_intel(state: &mut ArchPmu, max: u32, model: Model) -> Info
{
    let (eax, ebx, _, edx) = cpuid(intel::LEAF_PERFMON);
    let Some(perfmon) = intel::Perfmon::decode(eax, ebx, edx)
    else
    {
        return Info::NONE;
    };
    let Some(layout) = Layout::of(&perfmon)
    else
    {
        return Info::NONE;
    };
    let core = if max >= intel::LEAF_HYBRID
    {
        CoreType::decode(cpuid_subleaf(intel::LEAF_HYBRID, 0).0)
    }
    else
    {
        CoreType::Other
    };
    for (slot, event) in state.intel.iter_mut().zip(PmuEvent::ALL)
    {
        *slot = intel::encoding(&perfmon, model, core, event);
    }
    state.kind = Kind::Intel {
        version: perfmon.version,
    };
    state.user = layout.user;
    Info {
        counters: layout.user,
        width: perfmon.width,
        events: intel::events(&perfmon, model, core),
    }
}

/// The core counters of an AMD CPU of `model`, from CPUID.
fn amd_perfmon(model: Model) -> Option<amd::Perfmon>
{
    let max_ext = cpuid(0x8000_0000).0;
    if max_ext < amd::LEAF_EXT_FEATURES
    {
        return None;
    }
    let ext_ecx = cpuid(amd::LEAF_EXT_FEATURES).2;
    let v2 = (max_ext >= amd::LEAF_PERFMON_V2).then(|| {
        let (eax, ebx, _, _) = cpuid(amd::LEAF_PERFMON_V2);
        (eax, ebx)
    });
    amd::Perfmon::decode(model.family, ext_ecx, v2)
}

/// [`init`] on an AMD CPU of `model`.
fn init_amd(state: &mut ArchPmu, model: Model) -> Info
{
    let Some(perfmon) = amd_perfmon(model)
    else
    {
        return Info::NONE;
    };
    state.kind = Kind::Amd {
        global_ctl: perfmon.global_ctl,
    };
    state.user = perfmon.user();
    Info {
        counters: perfmon.user(),
        width: amd::WIDTH,
        events: amd::events(),
    }
}

/// The select and count MSRs of counter `i` of `kind`.
const fn counter_msrs(kind: Kind, i: u8) -> Option<(u32, u32)>
{
    let i = i as u32;
    match kind
    {
        Kind::Intel { .. } => Some((
            intel::MSR_PERFEVTSEL0.wrapping_add(i),
            intel::MSR_PMC0.wrapping_add(i),
        )),
        Kind::Amd { .. } =>
        {
            let select = amd::MSR_PERF_CTL0.wrapping_add(i.wrapping_mul(2));
            Some((select, select.wrapping_add(1)))
        }
        Kind::None => None,
    }
}

/// Stop counters `0..n` and set their counts to zero.
///
/// # Safety
/// Ring 0 on this CPU; `state.kind` is this CPU's and `n` at most its user
/// counters.
#[cfg(not(test))]
unsafe fn reset(state: &ArchPmu, n: u8)
{
    for i in 0..n
    {
        if let Some((select, count)) = counter_msrs(state.kind, i)
        {
            // SAFETY: the MSRs of a counter CPUID reports (contract); a zero
            // select stops it, and a zero count is valid on both vendors.
            unsafe { write_msr(select, 0) };
            // SAFETY: as above.
            unsafe { write_msr(count, 0) };
        }
    }
}

/// Test stub.
#[cfg(test)]
unsafe fn reset(_state: &ArchPmu, _n: u8) {}

/// Enable the user counters in the global control, where one gates them,
/// leaving every other counter's enable as it is.
///
/// # Safety
/// Ring 0 on this CPU; `state` is this CPU's.
#[cfg(not(test))]
unsafe fn enable_global(state: &ArchPmu)
{
    let msr = match state.kind
    {
        Kind::Intel { version } if version >= 2 => intel::MSR_PERF_GLOBAL_CTRL,
        Kind::Amd { global_ctl: true } => amd::MSR_GLOBAL_CTL,
        Kind::Intel { .. } | Kind::Amd { .. } | Kind::None => return,
    };
    // At most eight user counters on Intel and six on AMD, so the shift is
    // in range.
    let user = (1u64 << state.user).wrapping_sub(1);
    // SAFETY: the global control CPUID reports (version 2 or PerfMonV2).
    let global = unsafe { read_msr(msr) };
    // SAFETY: as above; the write sets only the enables of counters that exist.
    unsafe { write_msr(msr, global | user) };
}

/// Test stub.
#[cfg(test)]
unsafe fn enable_global(_state: &ArchPmu) {}

/// Write `value` to the event select MSR `msr`.
///
/// # Safety
/// Ring 0 on this CPU; `msr` is the select of a user counter CPUID reports,
/// and `value` an event select of `pmu::intel` or `pmu::amd`.
#[cfg(not(test))]
unsafe fn write_select(msr: u32, value: u64)
{
    // SAFETY: the caller's contract.
    unsafe { write_msr(msr, value) };
}

/// Test stub.
#[cfg(test)]
unsafe fn write_select(_msr: u32, _value: u64) {}

/// The event select that counts `event` in `mode` on a CPU of `state`, or
/// `None` where it does not count the event.
fn select(state: &ArchPmu, event: PmuEvent, mode: PmuMode) -> Option<u64>
{
    match state.kind
    {
        Kind::Intel { .. } => state
            .intel
            .get(usize::from(event.id()))
            .copied()
            .flatten()
            .map(|enc| intel::event_select(enc, mode)),
        Kind::Amd { .. } => amd::encoding(event).map(|enc| amd::event_select(enc, mode)),
        Kind::None => None,
    }
}

/// Program the user counters with `events` counting in `mode`, replacing the
/// configuration `state` holds, or release them for an empty list; the read
/// handles go to `handles`, in the order of the events. A released counter is
/// stopped at zero.
///
/// # Errors
/// `NotSupported` for more events than `info` has counters or an event the
/// CPU does not count; nothing is changed then.
///
/// # Safety
/// Ring 0 on this CPU with interrupts disabled; `state` and `info` are this
/// CPU's.
pub unsafe fn configure(
    state: &mut ArchPmu,
    info: Info,
    events: &EventList,
    mode: PmuMode,
    handles: &mut [u8],
) -> Result<(), SyscallError>
{
    let mut selects = [0u64; PMU_CONFIGURE_MAX];
    if events.len() > usize::from(info.counters)
    {
        return Err(SyscallError::NotSupported);
    }
    for (slot, event) in selects.iter_mut().zip(events.as_slice())
    {
        *slot = select(state, *event, mode).ok_or(SyscallError::NotSupported)?;
    }
    // SAFETY: ring 0 on this CPU (contract); the configured counters are user
    // counters.
    unsafe { reset(state, state.configured) };
    state.configured = 0;
    for ((i, sel), handle) in (0u8..)
        .zip(selects.iter().take(events.len()))
        .zip(handles.iter_mut())
    {
        if let Some((select_msr, _)) = counter_msrs(state.kind, i)
        {
            // SAFETY: counter i is a user counter (fewer events than user
            // counters, checked above), stopped at zero by the reset; the
            // select sets only the event, the unit mask, USR, OS and EN.
            unsafe { write_select(select_msr, *sel) };
        }
        *handle = i;
        state.configured = i.wrapping_add(1);
    }
    Ok(())
}

/// Set this CPU's `CR4.PCE` for a reader, else clear it.
///
/// # Safety
/// Ring 0 on this CPU with interrupts disabled.
#[cfg(not(test))]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "reader is data: the pmu_reader flag of the thread the grant is written for"
)]
pub unsafe fn apply_grant(_state: &ArchPmu, reader: bool)
{
    let cr4 = read_cr4();
    let want = if reader
    {
        cr4 | CR4_PCE
    }
    else
    {
        cr4 & !CR4_PCE
    };
    if want != cr4
    {
        // SAFETY: ring 0 (contract); PCE gates only ring 3's RDPMC.
        unsafe { write_cr4(want) };
    }
}

/// Test stub.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test
/// item.
#[cfg(test)]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "reader is data: the pmu_reader flag of the thread the grant is written for"
)]
pub unsafe fn apply_grant(_state: &ArchPmu, _reader: bool) {}

// ── The hardlockup detector's counter ─────────────────────────────────────────

/// One CPU's hardlockup counter as its NMI handler reads it, and the credit
/// its NMIs keep ([`nmi_plan`]): an element of the `HARDLOCKUP` slab.
/// Written by its CPU only: the counter's fields once, by [`arm_hardlockup`],
/// before `armed` is set and before the overflow can interrupt; the credit
/// by that CPU's NMIs. Every field is atomic, so an NMI that interrupts the
/// arming reads a consistent `armed`.
#[cfg(not(test))]
pub struct HardlockupWatch
{
    /// Whether the counter is armed; the fields below it are valid once set.
    armed: AtomicBool,
    /// The count's MSR.
    count: AtomicU32,
    /// The counter's width in bits.
    width: AtomicU32,
    /// The value the counter restarts from.
    initial: AtomicU64,
    /// The overflow test ([`Overflow`]): the status MSR, 0 for the top-bit
    /// test, its bit, and its reset MSR.
    status_msr: AtomicU32,
    status_bit: AtomicU64,
    reset_msr: AtomicU32,
    /// The NMIs this CPU's earlier NMIs owe: one for each NMI that served
    /// both a backtrace request and the counter's overflow, spent by an NMI
    /// that carries no source ([`nmi_plan`]).
    credit: AtomicU32,
}

#[cfg(not(test))]
impl HardlockupWatch
{
    /// The overflow test the fields hold.
    fn overflow(&self) -> Overflow
    {
        match self.status_msr.load(Ordering::Relaxed)
        {
            0 => Overflow::TopBit,
            msr => Overflow::Status {
                msr,
                bit: self.status_bit.load(Ordering::Relaxed),
                reset: self.reset_msr.load(Ordering::Relaxed),
            },
        }
    }
}

/// Base of the per-CPU `HardlockupWatch` slab, allocated by
/// [`init_hardlockup_storage`] in Phase 4; null before.
#[cfg(not(test))]
static HARDLOCKUP_PTR: core::sync::atomic::AtomicPtr<HardlockupWatch> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// The hardlockup slab: one [`HardlockupWatch`] per CPU.
#[cfg(not(test))]
const HARDLOCKUP_SLAB: crate::sched::PerCpuSlab =
    crate::sched::PerCpuSlab::of::<HardlockupWatch>("HARDLOCKUP");
#[cfg(not(test))]
const _: () = assert!(
    HARDLOCKUP_SLAB.sized_at_every_width(),
    "HARDLOCKUP slab overflows"
);

/// Allocate the per-CPU hardlockup slab for `cpu_count` CPUs, zero-filled
/// (no CPU armed, no credit). Called from
/// [`super::init_ap_percpu_storage`] in Phase 4, before any CPU arms.
#[cfg(not(test))]
pub fn init_hardlockup_storage(cpu_count: usize, allocator: &mut crate::mm::BuddyAllocator)
{
    let ptr =
        crate::sched::alloc_per_cpu_slab::<HardlockupWatch>(HARDLOCKUP_SLAB, cpu_count, allocator);
    HARDLOCKUP_PTR.store(ptr, Ordering::Release);
}

/// CPU `cpu`'s hardlockup record, or `None` past the boot CPUs or before
/// the slab is allocated.
#[cfg(not(test))]
fn watch_of(cpu: usize) -> Option<&'static HardlockupWatch>
{
    let cpu_count = crate::sched::CPU_COUNT.load(Ordering::Relaxed) as usize;
    if cpu >= cpu_count
    {
        return None;
    }
    let base = HARDLOCKUP_PTR.load(Ordering::Acquire);
    if base.is_null()
    {
        return None;
    }
    // SAFETY: cpu < cpu_count; the slab covers cpu_count elements.
    let slot = unsafe { base.add(cpu) };
    // SAFETY: every element is zero-initialised atomics, a valid
    // HardlockupWatch, live for the kernel's lifetime.
    Some(unsafe { &*slot })
}

/// How this CPU's counts are written: at full width where CPUID 01H reports
/// `IA32_PERF_CAPABILITIES` and it reports `FW_WRITE`, else sign-extended
/// from 32 bits.
#[cfg(not(test))]
fn count_write() -> CountWrite
{
    if cpuid(1).2 & intel::ECX_PDCM == 0
    {
        return CountWrite::SignExtended32;
    }
    // SAFETY: the MSR exists where CPUID 01H reports PDCM; reading it has no
    // side effect.
    let caps = unsafe { read_msr(intel::MSR_PERF_CAPABILITIES) };
    if caps & intel::PERF_CAP_FW_WRITE == 0
    {
        CountWrite::SignExtended32
    }
    else
    {
        CountWrite::FullWidth
    }
}

/// The kernel's counter of this CPU, from CPUID, as [`init`] described it
/// into `state`; `None` where the CPU has none the detector can program.
#[cfg(not(test))]
fn kernel_counter(state: &ArchPmu) -> Option<KernelCounter>
{
    match state.kind
    {
        Kind::Intel { .. } =>
        {
            let (eax, ebx, _, edx) = cpuid(intel::LEAF_PERFMON);
            let perfmon = intel::Perfmon::decode(eax, ebx, edx)?;
            let layout = Layout::of(&perfmon)?;
            intel::kernel_counter(&perfmon, layout.reserved, count_write())
        }
        Kind::Amd { .. } => amd_perfmon(Model::decode(cpuid(1).0)).map(|p| amd::kernel_counter(&p)),
        Kind::None => None,
    }
}

/// Arm the hardlockup detector on this CPU: program the kernel's counter to
/// count cycles from the value that overflows it after the detector's
/// period, at the TSC rate (`sched::hardlockup::period`), with its overflow
/// interrupt; record it in this CPU's [`HardlockupWatch`]; then deliver the
/// overflow interrupt as an NMI (`interrupts::deliver_perf_as_nmi`), the
/// last step, so no overflow arrives before the record is armed. Returns the
/// period in counted cycles.
///
/// # Errors
/// `no-counter` where the CPU has no kernel's counter the detector can
/// program (QEMU's TCG, and a KVM guest without a virtual PMU, among them),
/// `no-cycle-rate` without a TSC rate, `no-storage` before the slab.
///
/// # Safety
/// Ring 0 on this CPU with interrupts disabled, once, after [`init`]
/// described `state`, after this CPU's local APIC is initialised, and after
/// the boot CPU's `timer::init` took the TSC rate (`perfmon::arm_this_cpu`).
#[cfg(not(test))]
pub unsafe fn arm_hardlockup(state: &ArchPmu) -> Result<u64, crate::sched::hardlockup::NotArmed>
{
    use crate::sched::hardlockup::{self, NotArmed};
    let Some(counter) = kernel_counter(state)
    else
    {
        return Err(NotArmed::because("no-counter"));
    };
    let rate = super::timer::tsc_hz();
    if rate == 0
    {
        return Err(NotArmed::because("no-cycle-rate"));
    }
    let Some(watch) = watch_of(super::cpu::current_cpu() as usize)
    else
    {
        return Err(NotArmed::because("no-storage"));
    };
    let period = hardlockup::period(rate, counter.period_width);
    let initial = hardlockup::initial_value(period, counter.width);
    let control = counter.start.msr();
    // SAFETY: the counter's MSRs are those CPUID reports for this CPU
    // (kernel_counter); reading the control has no side effect.
    let current = unsafe { read_msr(control) };
    // SAFETY: as above; stopping the counter first leaves no count running
    // while it is written, and the stop keeps every other counter's field.
    unsafe { write_msr(control, counter.start.stopped(current)) };
    // SAFETY: as above; the count is within the counter's width.
    unsafe { write_msr(counter.count, initial) };
    if let Overflow::Status { bit, reset, .. } = counter.overflow
    {
        // SAFETY: the status reset MSR of a version 2 PMU; it clears only
        // the kernel's counter's overflow bit.
        unsafe { write_msr(reset, bit) };
    }
    if let Some(global) = counter.global
    {
        // SAFETY: the global control CPUID reports; reading it has no side
        // effect.
        let enables = unsafe { read_msr(global.msr) };
        // SAFETY: as above; the write adds only the kernel's counter's enable.
        unsafe { write_msr(global.msr, enables | global.bit) };
    }
    watch.count.store(counter.count, Ordering::Relaxed);
    watch
        .width
        .store(u32::from(counter.width), Ordering::Relaxed);
    watch.initial.store(initial, Ordering::Relaxed);
    let (status_msr, status_bit, reset_msr) = match counter.overflow
    {
        Overflow::Status { msr, bit, reset } => (msr, bit, reset),
        Overflow::TopBit => (0, 0, 0),
    };
    watch.status_msr.store(status_msr, Ordering::Relaxed);
    watch.status_bit.store(status_bit, Ordering::Relaxed);
    watch.reset_msr.store(reset_msr, Ordering::Relaxed);
    // Release: an NMI of this CPU that reads armed reads the fields above.
    watch.armed.store(true, Ordering::Release);
    // SAFETY: as above; reading the control has no side effect.
    let current = unsafe { read_msr(control) };
    // SAFETY: as above; the start sets only the kernel's counter's field or
    // select.
    unsafe { write_msr(control, counter.start.started(current)) };
    // SAFETY: this CPU's local APIC is initialised (contract).
    unsafe { super::interrupts::deliver_perf_as_nmi() };
    Ok(period)
}

/// Stop the hardlockup detector's counter on this CPU, armed or not. The CPU's
/// [`HardlockupWatch`] stays armed, so an overflow already on its way still finds
/// its source.
///
/// # Safety
/// Ring 0 on this CPU with interrupts disabled, after [`arm_hardlockup`];
/// `state` is this CPU's.
#[cfg(not(test))]
pub unsafe fn disarm_hardlockup(state: &ArchPmu)
{
    let armed = watch_of(super::cpu::current_cpu() as usize)
        .is_some_and(|watch| watch.armed.load(Ordering::Relaxed));
    let Some(counter) = kernel_counter(state).filter(|_| armed)
    else
    {
        return;
    };
    let control = counter.start.msr();
    // SAFETY: a control MSR CPUID reports for this CPU (kernel_counter);
    // reading it has no side effect.
    let current = unsafe { read_msr(control) };
    // SAFETY: as above; the stop keeps every other counter's field.
    unsafe { write_msr(control, counter.start.stopped(current)) };
}

/// What one NMI does ([`nmi_plan`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NmiPlan
{
    /// Serve the sources the NMI carries, none for an NMI an earlier one owes.
    Serve
    {
        /// Print the frame for a pending backtrace request.
        backtrace: bool,
        /// Run the hardlockup check on the counter's overflow, then re-arm
        /// it.
        overflow: bool,
        /// The credit the CPU's record keeps after this NMI.
        credit: u32,
    },
    /// Take the fatal hardware-NMI path: the NMI carries no known source and
    /// no earlier NMI owes it.
    Fatal,
}

/// The NMI-source decision. NMIs coalesce, so each NMI checks every source:
/// `requested`, a pending backtrace request, and `overflowed`, the kernel's
/// counter's overflow; `credit` counts the NMIs the CPU's earlier NMIs owe.
///
/// Each source raises one NMI edge, and an edge lands as an NMI only where
/// none waits: one NMI is latched while the handler runs, and an edge that
/// lands on a waiting one is lost into it (Intel SDM Vol. 3A § 6.7.1). An
/// NMI that serves both sources so consumed at least one of their two edges
/// and owes at most one NMI: it adds one credit. The owed NMI can be the one
/// latched behind it or come at any later instruction, since a backtrace
/// request is counted before its IPI is sent and no IPI's delivery is
/// bounded in time (the x2APIC ICR reports no delivery, § 11.12.9), so the
/// credit has no time window. An NMI that carries no source spends one
/// credit and serves nothing; one with no source and no credit is fatal, as
/// a hardware NMI always was. An NMI with a source keeps the credit: the
/// owed edge may still be in flight.
///
/// The credit never exceeds the NMIs not yet planned (the request edges in
/// flight, an NMI latched, and one taken that has not planned) plus the
/// edges the hardware lost. Where the two edges coalesced none is owed, and
/// the unspent credit spares one later NMI that carries no source, as a ping
/// NMI the CPU loses leaves a request that spares one.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "two facts of one NMI, each a bit: the sources it found"
)]
pub const fn nmi_plan(requested: bool, overflowed: bool, credit: u32) -> NmiPlan
{
    if requested || overflowed
    {
        NmiPlan::Serve {
            backtrace: requested,
            overflow: overflowed,
            credit: if requested && overflowed
            {
                credit.saturating_add(1)
            }
            else
            {
                credit
            },
        }
    }
    else if let Some(credit) = credit.checked_sub(1)
    {
        NmiPlan::Serve {
            backtrace: false,
            overflow: false,
            credit,
        }
    }
    else
    {
        NmiPlan::Fatal
    }
}

/// What this CPU's NMI, which took a backtrace request when `requested`,
/// does ([`nmi_plan`]): reads whether the kernel's counter overflowed, and
/// updates the credit the CPU's record keeps.
///
/// # Safety
/// NMI context on CPU `cpu`.
#[cfg(not(test))]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "requested is data: whether this NMI took a backtrace request"
)]
pub unsafe fn nmi_sources(cpu: usize, requested: bool) -> NmiPlan
{
    let Some(watch) = watch_of(cpu)
    else
    {
        return nmi_plan(requested, false, 0);
    };
    let overflowed = watch.armed.load(Ordering::Acquire) && {
        let overflow = watch.overflow();
        let count = watch.count.load(Ordering::Relaxed);
        let width = u8::try_from(watch.width.load(Ordering::Relaxed)).unwrap_or(0);
        // SAFETY: the armed counter's status or count MSR, which CPUID
        // reported; reading it has no side effect.
        let value = unsafe { read_msr(overflow.msr(count)) };
        overflow.overflowed(value, width)
    };
    // Relaxed: only this CPU's NMIs, which do not overlap, touch the credit.
    let plan = nmi_plan(requested, overflowed, watch.credit.load(Ordering::Relaxed));
    if let NmiPlan::Serve { credit, .. } = plan
    {
        watch.credit.store(credit, Ordering::Relaxed);
    }
    plan
}

/// Re-arm this CPU's kernel's counter after its overflow: restart the count
/// from its initial value, clear its overflow status, and deliver the next
/// overflow interrupt as an NMI again (a delivery masks the LVT entry).
///
/// # Safety
/// NMI context on CPU `cpu`, after [`nmi_sources`] found the overflow.
#[cfg(not(test))]
pub unsafe fn rearm_hardlockup(cpu: usize)
{
    let Some(watch) = watch_of(cpu)
    else
    {
        return;
    };
    let (count, initial) = (
        watch.count.load(Ordering::Relaxed),
        watch.initial.load(Ordering::Relaxed),
    );
    // SAFETY: the armed counter's count MSR; the value is within its width.
    unsafe { write_msr(count, initial) };
    if let Overflow::Status { bit, reset, .. } = watch.overflow()
    {
        // SAFETY: the status reset MSR of a version 2 PMU; it clears only
        // the kernel's counter's overflow bit.
        unsafe { write_msr(reset, bit) };
    }
    // SAFETY: this CPU's local APIC is initialised before it armed.
    unsafe { super::interrupts::deliver_perf_as_nmi() };
}

#[cfg(test)]
mod tests
{
    use std::collections::BTreeSet;

    use super::*;

    /// Where the model's NMI handler is (`idt::nmi_handler`).
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Step
    {
        /// Taken: next it takes one pending request.
        Entered,
        /// The request taken or not: next it reads the overflow and plans
        /// ([`nmi_plan`]).
        Took
        {
            requested: bool
        },
        /// Served: next it returns (`iretq`).
        Served,
    }

    /// One target CPU and the events around it. Each request is counted
    /// (`interrupts::request_nmi_backtrace`'s increment) before its IPI's
    /// edge lands; the counter's overflow sets its status and lands its edge;
    /// a hardware NMI lands an edge. An edge lands as an NMI only where none
    /// waits (one latched behind the NMI in service, or one not yet taken),
    /// and is lost into a waiting one otherwise (Intel SDM Vol. 3A § 6.7.1).
    #[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
    #[expect(
        clippy::struct_excessive_bools,
        reason = "each flag is an independent fact of the modelled CPU (an event \
                  happened, a status bit set, an edge waiting, a fatal plan), not \
                  a mode an enum would name"
    )]
    struct World
    {
        /// The requests counted, and those whose edge landed, by bit.
        counted: u8,
        landed: u8,
        /// The overflow happened; the hardware NMI's edge landed.
        overflowed: bool,
        hardware: bool,
        /// The pending request count, the overflow status, the credit.
        pending: u32,
        status: bool,
        credit: u32,
        /// An edge waits to be taken.
        waiting: bool,
        /// The handler's step, `None` outside it.
        step: Option<Step>,
        /// Edges landed, edges lost, NMIs taken, frames printed, overflows
        /// served.
        edges: u32,
        lost: u32,
        nmis: u32,
        frames: u32,
        overflows: u32,
        /// An NMI planned `Fatal`; nothing runs after it.
        fatal: bool,
    }

    impl World
    {
        /// `self` with one more edge landed.
        fn edge(mut self) -> Self
        {
            self.edges += 1;
            if self.waiting
            {
                self.lost += 1;
            }
            self.waiting = true;
            self
        }

        /// The NMIs not yet planned: the request edges counted and not yet
        /// landed, an edge waiting, and an NMI taken that has not planned.
        fn unplanned(self) -> u32
        {
            (self.counted & !self.landed).count_ones()
                + u32::from(self.waiting)
                + u32::from(matches!(self.step, Some(Step::Entered | Step::Took { .. })))
        }
    }

    /// The events one exploration offers: `senders` requests, and a
    /// hardware NMI when `hardware`.
    struct Scenario
    {
        senders: u8,
        hardware: bool,
    }

    /// Every state one event or one handler step leads to from `w` in
    /// scenario `s`.
    fn moves(w: World, s: &Scenario) -> Vec<World>
    {
        let mut next = Vec::new();
        if w.fatal
        {
            return next;
        }
        for bit in (0..s.senders).map(|i| 1u8 << i)
        {
            if w.counted & bit == 0
            {
                let mut v = w;
                v.counted |= bit;
                v.pending += 1;
                next.push(v);
            }
            else if w.landed & bit == 0
            {
                let mut v = w;
                v.landed |= bit;
                next.push(v.edge());
            }
        }
        if !w.overflowed
        {
            let mut v = w;
            v.overflowed = true;
            v.status = true;
            next.push(v.edge());
        }
        if s.hardware && !w.hardware
        {
            let mut v = w;
            v.hardware = true;
            next.push(v.edge());
        }
        let mut v = w;
        match w.step
        {
            None if w.waiting =>
            {
                v.waiting = false;
                v.nmis += 1;
                v.step = Some(Step::Entered);
                next.push(v);
            }
            None =>
            {}
            Some(Step::Entered) =>
            {
                v.step = Some(Step::Took {
                    requested: w.pending > 0,
                });
                v.pending = w.pending.saturating_sub(1);
                next.push(v);
            }
            Some(Step::Took { requested }) => match nmi_plan(requested, w.status, w.credit)
            {
                NmiPlan::Fatal =>
                {
                    v.fatal = true;
                    next.push(v);
                }
                NmiPlan::Serve {
                    backtrace,
                    overflow,
                    credit,
                } =>
                {
                    v.frames += u32::from(backtrace);
                    if overflow
                    {
                        v.overflows += 1;
                        v.status = false;
                    }
                    v.credit = credit;
                    v.step = Some(Step::Served);
                    next.push(v);
                }
            },
            Some(Step::Served) =>
            {
                v.step = None;
                next.push(v);
            }
        }
        next
    }

    /// Every state reachable from `w` into `seen`, and the final ones,
    /// where nothing more can happen, into `ends`.
    fn explore(w: World, s: &Scenario, seen: &mut BTreeSet<World>, ends: &mut Vec<World>)
    {
        if !seen.insert(w)
        {
            return;
        }
        let next = moves(w, s);
        if next.is_empty()
        {
            ends.push(w);
        }
        for v in next
        {
            explore(v, s, seen, ends);
        }
    }

    // Defect caught: an NMI an earlier NMI owes taken as a hardware NMI,
    // which halts a CPU that is not wedged (the IPI of a request that an
    // overflow NMI took landing after that NMI returned); a source dropped; a
    // hardware NMI spared where the hardware lost no edge; a credit beyond
    // the edges still to land and those the hardware lost.
    #[test]
    fn every_order_serves_each_source_and_halts_only_on_a_hardware_nmi()
    {
        for senders in 1..=2u8
        {
            for hardware in [false, true]
            {
                let mut seen = BTreeSet::new();
                let mut ends = Vec::new();
                let s = Scenario { senders, hardware };
                explore(World::default(), &s, &mut seen, &mut ends);
                // The credit's bound, in every state of every order.
                for w in &seen
                {
                    assert!(w.credit <= w.unplanned() + w.lost, "credit past its bound");
                }
                assert!(!ends.is_empty());
                for end in &ends
                {
                    if hardware
                    {
                        // Spared only where the hardware lost an edge.
                        assert!(end.fatal || end.lost > 0, "hardware NMI spared");
                        continue;
                    }
                    assert!(!end.fatal, "an owed NMI taken as a hardware NMI");
                    assert_eq!((end.overflows, end.status), (1, false));
                    assert_eq!(end.frames + end.pending, u32::from(senders));
                    // What a lost edge leaves: a request or a credit, one each.
                    assert!(end.pending + end.credit <= end.lost);
                }
                // The orders include the defect's: an overflow NMI took the
                // request, returned, and the request's NMI came later.
                assert!(
                    seen.iter()
                        .any(|w| w.credit == 1 && w.step.is_none() && !w.waiting)
                );
            }
        }
    }
}
