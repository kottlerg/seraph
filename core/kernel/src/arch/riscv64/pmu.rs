// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/pmu.rs

//! A hart's performance counters through the SBI PMU extension: describe them
//! at bring-up, configure the user counters, and grant U-mode their reads
//! through `scounteren` (core/kernel/docs/perfmon.md).
//!
//! The firmware owns the counters' selectors (`mhpmevent`), so a counter is
//! claimed with `sbi_pmu_counter_config_matching` and released with
//! `sbi_pmu_counter_stop` and its reset flag. The user counters are the
//! programmable hardware counters but the highest (`pmu::riscv::Layout`); a
//! read handle is the counter's CSR offset from `cycle`. The highest is the
//! kernel's, which the hardlockup detector counts S-mode cycles on and takes
//! its overflow through the SBI SSE extension (`super::sse`,
//! [`arm_hardlockup`]).

#[cfg(not(test))]
use crate::sched::hardlockup::NotArmed;
#[cfg(not(test))]
use pmu::riscv::{
    CFG_SET_MINH, CFG_SET_UINH, CFG_SET_VSINH, CFG_SET_VUINH, Counter, CounterInfo, EXT_PMU,
    FID_COUNTER_CONFIG_MATCHING, FID_COUNTER_GET_INFO, FID_COUNTER_START, FID_COUNTER_STOP,
    FID_NUM_COUNTERS, Layout, SIE_LCOFIE, START_SET_INIT_VALUE, STOP_RESET, claimed_index,
    config_flags, event_index, fixed_counter, has_sscofpmf,
};
#[cfg(not(test))]
use pmu::{EventList, Info, PmuEvent, PmuMode};
#[cfg(not(test))]
use syscall::SyscallError;

#[cfg(not(test))]
use super::sbi::{sbi_call, sbi_call5};

/// SBI Base extension ID.
#[cfg(not(test))]
const SBI_EXT_BASE: u64 = 0x10;
/// `sbi_probe_extension` function ID.
#[cfg(not(test))]
const SBI_PROBE_EXTENSION: u64 = 3;

/// The most SBI counter indices a hart's description takes: a counter mask
/// is one `u64`.
#[cfg(not(test))]
const MAX_INDICES: usize = 64;

/// One hart's counter state, in its `PerCpuData`; read and written only by
/// that hart, with interrupts disabled.
pub struct ArchPmu
{
    /// The SBI indices of the user counters.
    user: u64,
    /// The SBI indices the current configuration holds.
    configured: u64,
    /// The `scounteren` bits of the configured counters.
    grant: u64,
}

impl ArchPmu
{
    /// No counters.
    pub const fn new() -> Self
    {
        Self {
            user: 0,
            configured: 0,
            grant: 0,
        }
    }

    /// Whether a configuration holds counters on this hart.
    #[cfg(not(test))]
    pub const fn configured(&self) -> bool
    {
        self.configured != 0
    }
}

/// The SBI description of counter `index`, or `None` where the firmware
/// gives none.
#[cfg(not(test))]
fn counter_info(index: u64) -> Option<CounterInfo>
{
    // SAFETY: PMU counter_get_info takes a counter index, names no address,
    // and returns the description in a register.
    let ret = unsafe { sbi_call(EXT_PMU, FID_COUNTER_GET_INFO, index, 0, 0) };
    (ret.error == 0).then(|| CounterInfo::decode(ret.value))
}

/// Claim a counter among `mask` for `event` with `flags`, which neither
/// clear nor start it (`config_flags`): its SBI index, or `None` where no
/// counter of `mask` counts it. The fixed `cycle` or `instret` counter the
/// firmware answers with on a hart with Smcntrpmf (`claimed_index`) is no
/// claim: its value is untouched, and the filter the request wrote into its
/// `mcyclecfg` or `minstretcfg` is written back at once (`reset_fixed`).
#[cfg(not(test))]
fn config_matching(mask: u64, flags: u64, event: PmuEvent) -> Option<u64>
{
    // SAFETY: PMU counter_config_matching takes a counter mask, flags, an
    // event index and event data 0, and names no address; the claim it makes
    // is this module's, which manages the counters.
    let ret = unsafe {
        sbi_call5(
            EXT_PMU,
            FID_COUNTER_CONFIG_MATCHING,
            [0, mask, flags, event_index(event), 0],
        )
    };
    if ret.error != 0
    {
        return None;
    }
    let claimed = claimed_index(mask, ret.value);
    if claimed.is_none() && fixed_counter(event) == Some(ret.value)
    {
        reset_fixed(event);
    }
    claimed
}

/// Write the filter of `event`'s fixed counter (`pmu::riscv::fixed_counter`)
/// to the one a request with no inhibit flag gives it, counting every mode
/// but M-mode. Offered that counter alone, the firmware answers with it only
/// on a hart with Smcntrpmf, where it writes the counter's `mcyclecfg` or
/// `minstretcfg` and leaves its value; elsewhere it refuses and nothing
/// changes.
#[cfg(not(test))]
fn reset_fixed(event: PmuEvent)
{
    if let Some(index) = fixed_counter(event)
    {
        // SAFETY: as in config_matching: scalar arguments, no address, and the
        // fixed counter's filter is this module's to write.
        let _ = unsafe {
            sbi_call5(
                EXT_PMU,
                FID_COUNTER_CONFIG_MATCHING,
                [0, 1 << index, 0, event_index(event), 0],
            )
        };
    }
}

/// Whether this hart has Sscofpmf with its overflow interrupt delegated to
/// S-mode: set `sie.LCOFIE`, read `sie` back (`pmu::riscv::has_sscofpmf`),
/// and clear the bit again, which nothing else sets.
///
/// # Safety
/// S-mode on this hart with interrupts disabled, so the enable admits no
/// interrupt while it is set.
#[cfg(not(test))]
unsafe fn probe_sscofpmf() -> bool
{
    let sie: u64;
    // SAFETY: csrs, csrr and csrc of sie are S-mode accesses to this hart's
    // interrupt enables; with sstatus.SIE clear (contract) the enable admits
    // no interrupt, and the bit is cleared before the sequence ends.
    unsafe {
        core::arch::asm!(
            "csrs sie, {bit}",
            "csrr {sie}, sie",
            "csrc sie, {bit}",
            bit = in(reg) SIE_LCOFIE,
            sie = out(reg) sie,
            options(nostack, nomem),
        );
    }
    has_sscofpmf(sie)
}

/// Start the claimed counter `index` at zero; whether the firmware did.
#[cfg(not(test))]
fn start(index: u64) -> bool
{
    // SAFETY: PMU counter_start takes a counter index, a mask, flags and an
    // initial value; without the snapshot flag it names no address. The
    // counter is one this module claimed.
    let ret = unsafe {
        sbi_call5(
            EXT_PMU,
            FID_COUNTER_START,
            [index, 1, START_SET_INIT_VALUE, 0, 0],
        )
    };
    ret.error == 0
}

/// Stop and release every counter of `mask` (SBI indices).
#[cfg(not(test))]
fn release(mask: u64)
{
    let mut rest = mask;
    while rest != 0
    {
        let index = u64::from(rest.trailing_zeros());
        rest &= rest.wrapping_sub(1);
        // A counter that is not claimed answers an error, which leaves nothing
        // to undo.
        // SAFETY: PMU counter_stop takes a counter index, a mask and flags,
        // names no address, and releases a counter only this module claims.
        let _ = unsafe { sbi_call(EXT_PMU, FID_COUNTER_STOP, index, 1, STOP_RESET) };
    }
}

/// This hart's counters as `pmu::riscv::Layout` divides them, or why it has
/// none the kernel takes: no Sscofpmf with its overflow interrupt delegated to
/// S-mode (`probe_sscofpmf`), without which the firmware cannot filter a
/// counter by privilege mode and no counter raises an overflow interrupt, or
/// no SBI PMU extension.
///
/// # Safety
/// S-mode on this hart with interrupts disabled.
#[cfg(not(test))]
unsafe fn describe() -> Result<Layout, &'static str>
{
    // SAFETY: S-mode with interrupts disabled (contract).
    if !unsafe { probe_sscofpmf() }
    {
        return Err("no-sscofpmf");
    }
    if !probe(EXT_PMU)
    {
        return Err("no-sbi-pmu");
    }
    // SAFETY: PMU num_counters takes no argument and names no address.
    let num = unsafe { sbi_call(EXT_PMU, FID_NUM_COUNTERS, 0, 0, 0) };
    if num.error != 0
    {
        return Err("no-sbi-pmu");
    }
    let count = usize::try_from(num.value).map_or(MAX_INDICES, |n| n.min(MAX_INDICES));
    let mut counters = [Counter {
        index: 0,
        info: CounterInfo::decode(1 << 63),
    }; MAX_INDICES];
    for (index, slot) in (0u8..).zip(counters.iter_mut().take(count))
    {
        if let Some(info) = counter_info(u64::from(index))
        {
            *slot = Counter { index, info };
        }
    }
    Ok(Layout::of(counters.iter().take(count).copied()))
}

/// Describe this hart's counters into `state`: the user counters, their
/// width and the events they count, probed one by one. `Info::NONE` where the
/// hart has no counters the kernel takes ([`describe`]), a user reader's
/// counts then including the kernel's execution, or leaves no user counter.
/// Each hart probes itself, so harts that differ describe different
/// counters, as `CAP_INFO_PMU_COUNTERS` reports them per CPU. On a hart with
/// Smcntrpmf it sets the filter of `cycle` and `instret` first
/// (`reset_fixed`), the one a refused claim's write is undone to.
///
/// The user counters are released in the firmware first. A hart that comes back from
/// a system sleep gets here with the counters of its last configuration still claimed:
/// the resume keeps the firmware's claims, and the CPU's record of them starts empty.
///
/// # Safety
/// S-mode on the hart being initialised, with interrupts disabled.
#[cfg(not(test))]
pub unsafe fn init(state: &mut ArchPmu) -> Info
{
    // SAFETY: S-mode with interrupts disabled (contract).
    let Ok(layout) = (unsafe { describe() })
    else
    {
        return Info::NONE;
    };
    if layout.user == 0
    {
        return Info::NONE;
    }
    release(layout.user);
    reset_fixed(PmuEvent::Cycles);
    reset_fixed(PmuEvent::Instructions);
    let mut events = 0;
    for event in PmuEvent::ALL
    {
        if let Some(index) = config_matching(layout.user, 0, event)
        {
            release(1 << index);
            events |= event.bit();
        }
    }
    state.user = layout.user;
    Info {
        counters: layout.counters(),
        width: layout.width,
        events,
    }
}

/// Whether the firmware offers SBI extension `ext`.
#[cfg(not(test))]
pub(super) fn probe(ext: u64) -> bool
{
    // SAFETY: Base sbi_probe_extension takes an extension ID, names no
    // address, and reads the firmware's state only.
    let ret = unsafe { sbi_call(SBI_EXT_BASE, SBI_PROBE_EXTENSION, ext, 0, 0) };
    ret.error == 0 && ret.value != 0
}

/// The rate of `cycle` in cycles a second, measured once by the first hart
/// that arms the detector and used by every hart; 0 before.
#[cfg(not(test))]
static CYCLE_RATE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The flags of the detector's claim: count S-mode alone.
#[cfg(not(test))]
const RESERVED_FLAGS: u64 = CFG_SET_MINH | CFG_SET_VUINH | CFG_SET_VSINH | CFG_SET_UINH;

/// Read `cycle`, by CSR number since the kernel's target feature set does not
/// name the counters.
#[cfg(not(test))]
fn read_cycle() -> u64
{
    let value: u64;
    // SAFETY: an S-mode read of the read-only `cycle` CSR, which the firmware
    // grants S-mode (`mcounteren.CY`), as the U-mode grant of
    // `interrupts::USER_COUNTERS` needs too.
    unsafe {
        core::arch::asm!("csrr {}, 0xC00", out(reg) value, options(nostack, nomem));
    }
    value
}

/// Read `time`.
#[cfg(not(test))]
fn read_time() -> u64
{
    let value: u64;
    // SAFETY: an S-mode read of the read-only `time` CSR.
    unsafe {
        core::arch::asm!("csrr {}, time", out(reg) value, options(nostack, nomem));
    }
    value
}

/// Measure `cycle`'s rate against `time` over about a millisecond of the
/// discovered timebase; `None` without one.
#[cfg(not(test))]
fn calibrate() -> Option<u64>
{
    let freq = crate::platform::kernel_mmio().timebase_freq;
    let window = freq / 1000;
    if window == 0
    {
        return None;
    }
    let t0 = read_time();
    let c0 = read_cycle();
    let mut t1 = t0;
    while t1.wrapping_sub(t0) < window
    {
        core::hint::spin_loop();
        t1 = read_time();
    }
    let c1 = read_cycle();
    crate::sched::hardlockup::rate(c1.wrapping_sub(c0), t1.wrapping_sub(t0), freq)
        .filter(|&r| r != 0)
}

/// Arm the hardlockup detector on this hart: claim the kernel's counter for
/// S-mode cycles, set its period from the measured cycle rate, and register
/// the SBI SSE local PMU overflow event for its overflow (`sse::arm`).
/// Returns the period in cycles.
///
/// # Errors
/// Why the hart did not arm: no Sscofpmf, no SBI PMU or SSE extension, no
/// kernel's counter or a refused claim, no rate, or a refused SSE step. The
/// counter is released again on a refusal after its claim.
///
/// # Safety
/// S-mode on this hart with interrupts disabled, once, after [`init`], and
/// after Phase 4 allocated the SSE stacks. `_state` is this hart's, unread:
/// the signature is the arch interface's.
#[cfg(not(test))]
pub unsafe fn arm_hardlockup(_state: &ArchPmu) -> Result<u64, NotArmed>
{
    use core::sync::atomic::Ordering;
    // SAFETY: S-mode on this hart with interrupts disabled (contract), before
    // it registers the event that takes the overflow interrupt's delegation.
    let index = unsafe { describe() }
        .and_then(|layout| layout.reserved.ok_or("no-counter"))
        .map_err(NotArmed::because)?;
    if !probe(super::sse::EXT_SSE)
    {
        return Err(NotArmed::because("no-sse"));
    }
    let counter = counter_info(u64::from(index))
        .and_then(|info| Some((info.width, info.programmable()?)))
        .ok_or(NotArmed::because("counter-info"))?;
    let (width, offset) = counter;
    let claimed = config_matching(1 << index, RESERVED_FLAGS, PmuEvent::Cycles);
    if claimed != Some(u64::from(index))
    {
        if let Some(other) = claimed
        {
            release(1 << other);
        }
        return Err(NotArmed::because("counter-claim"));
    }
    let mut rate = CYCLE_RATE.load(Ordering::Relaxed);
    if rate == 0
    {
        rate = calibrate().unwrap_or(0);
        CYCLE_RATE.store(rate, Ordering::Relaxed);
    }
    if rate == 0
    {
        release(1 << index);
        return Err(NotArmed::because("no-cycle-rate"));
    }
    let period = crate::sched::hardlockup::period(rate, width);
    // SAFETY: S-mode on this hart with interrupts disabled, once, after the
    // SSE stacks are allocated (contract); the counter is claimed above.
    unsafe { super::sse::arm(index, offset, width, period) }
        .inspect_err(|_| release(1 << index))?;
    Ok(period)
}

/// Disarm the hardlockup detector on this hart, armed or not: unregister its
/// event, then stop and release its counter. `_state` is this hart's, unread:
/// the signature is the arch interface's.
///
/// # Safety
/// S-mode on this hart with interrupts disabled, outside the event's handler.
#[cfg(not(test))]
pub unsafe fn disarm_hardlockup(_state: &ArchPmu)
{
    if let Some(index) = super::sse::armed_counter()
    {
        // SAFETY: the caller's contract is the callee's.
        unsafe { super::sse::disarm() };
        release(1 << index);
    }
}

/// Program the user counters with `events` counting in `mode`, replacing the
/// configuration `state` holds, or release them for an empty list; the read
/// handles go to `handles`, in the order of the events.
///
/// Where the hardlockup detector is armed, its counter is released first and
/// claimed and started again after (`sse::armed_counter`), a new period: a
/// platform that counts each event on one counter alone (QEMU counts cycles
/// on the first counter claimed for them, `target/riscv/tcg/pmu.c`) then counts
/// the configuration's events, and the detector's counter while no
/// configuration counts cycles. A claim refused there disarms the detector
/// on this hart (`sse::disarm`), which the log names.
///
/// # Errors
/// `NotSupported` for more events than `info` has counters, an event
/// `info` does not count, or an event no free counter takes; the previous
/// configuration is then released only in the last case.
///
/// # Safety
/// S-mode on this hart with interrupts disabled; `state` and `info` are this
/// hart's.
#[cfg(not(test))]
pub unsafe fn configure(
    state: &mut ArchPmu,
    info: Info,
    events: &EventList,
    mode: PmuMode,
    handles: &mut [u8],
) -> Result<(), SyscallError>
{
    let detector = super::sse::armed_counter();
    if let Some(index) = detector
    {
        release(1 << index);
    }
    let result = configure_counters(state, info, events, mode, handles);
    if let Some(index) = detector
        && (config_matching(1 << index, RESERVED_FLAGS, PmuEvent::Cycles) != Some(index)
            || !super::sse::restart())
    {
        release(1 << index);
        // SAFETY: S-mode on this hart with interrupts disabled, in syscall
        // context (contract).
        unsafe { super::sse::disarm() };
        crate::kprintln!(
            "hardlockup: cpu{} disarmed reason=counter-claim",
            super::cpu::current_cpu()
        );
    }
    result
}

/// [`configure`]'s programming of the user counters.
#[cfg(not(test))]
fn configure_counters(
    state: &mut ArchPmu,
    info: Info,
    events: &EventList,
    mode: PmuMode,
    handles: &mut [u8],
) -> Result<(), SyscallError>
{
    if events.len() > usize::from(info.counters) || events.mask() & !info.events != 0
    {
        return Err(SyscallError::NotSupported);
    }
    release(state.configured);
    state.configured = 0;
    state.grant = 0;
    let flags = config_flags(mode);
    for (event, handle) in events.as_slice().iter().zip(handles.iter_mut())
    {
        let free = state.user & !state.configured;
        let claimed = config_matching(free, flags, *event).and_then(|index| {
            state.configured |= 1 << index;
            if !start(index)
            {
                return None;
            }
            counter_info(index)
                .and_then(|c| c.programmable())
                .and_then(|offset| u8::try_from(offset).ok())
        });
        let Some(offset) = claimed
        else
        {
            release(state.configured);
            state.configured = 0;
            state.grant = 0;
            return Err(SyscallError::NotSupported);
        };
        state.grant |= 1 << offset;
        *handle = offset;
    }
    Ok(())
}

/// Write this hart's `scounteren`: `cycle` alone
/// (`interrupts::USER_COUNTERS`), with the configured counters for a reader.
///
/// # Safety
/// S-mode on this hart with interrupts disabled; `state` is this hart's.
#[cfg(not(test))]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "reader is data: the pmu_reader flag of the thread the grant is written for"
)]
pub unsafe fn apply_grant(state: &ArchPmu, reader: bool)
{
    let grant = if reader
    {
        super::interrupts::USER_COUNTERS | state.grant
    }
    else
    {
        super::interrupts::USER_COUNTERS
    };
    // SAFETY: csrw scounteren is a privileged S-mode instruction on a per-hart
    // register that gates U-mode counter reads only; the caller is in S-mode.
    unsafe {
        core::arch::asm!(
            "csrw scounteren, {grant}",
            grant = in(reg) grant,
            options(nostack, nomem),
        );
    }
}
