// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/aia.rs

//! RISC-V Advanced Interrupt Architecture: the supervisor-level APLIC domains in
//! MSI delivery mode, and each hart's supervisor-level IMSIC interrupt file.
//!
//! The kernel requires AIA (Ssaia, an APLIC and an IMSIC) and has no other
//! external-interrupt path: [`init_bsp`] halts the boot without them.
//!
//! # Domains
//! A machine has a supervisor-level APLIC domain per socket or I/O die, each
//! with its own sources; the bootloader reports every one (`KernelMmio::aplics`)
//! with the interrupt id below its source 1 (`gsi_base`), so source `s` of a
//! domain is id `gsi_base + s` (`abi/boot-protocol/README.md` § riscv64
//! Interrupt Ids). [`init_bsp`] admits each domain whose window, source count
//! and ids pass `aia_encoding::admit_domain` and that holds MSI delivery mode,
//! and keeps the admitted ones in [`DOMAINS`] sorted by `gsi_base`; an id is
//! located in them by a binary search (`aia_encoding::locate`). [`probe_domains`]
//! then checks that each one forwards (§ Probe). A refused domain is logged
//! with its id range and the check it failed, its base on the serial port
//! alone, and implements no id; one refused after its window check passed is
//! disabled, so a domain the firmware left enabled forwards into no identity
//! the kernel hands out. The boot halts when none is left.
//!
//! # Delivery
//! The M-mode firmware delegates every wired source to a supervisor-level APLIC
//! domain and programs the MSI address configuration of the supervisor-level
//! domains, which only the machine-level root domain holds. The kernel runs
//! each domain in MSI delivery mode: a routed source's `target`
//! register names a hart (its hart index, which is its hart id, as the boot
//! checked against `ImsicLayout::s_file_address`) and an interrupt identity
//! (EID) in that hart's supervisor-level IMSIC file. An asserted, enabled source
//! is forwarded as a write to that file, which raises the hart's supervisor
//! external interrupt (`sip.SEIP`); the trap claims the identity through the
//! `stopei` CSR ([`claim`]), whose entry in the hart's EID row
//! `irq::dispatch_device_irq` delivers.
//!
//! # Interprocessor interrupts
//! Identity [`IPI_EID`] of every file is the kernel's own: a hart sends another
//! an IPI, a TLB shootdown or a wake, by a store of it to that hart's file
//! ([`send_ipi`]), with no firmware call and no state two sends share. It is the
//! file's highest-priority identity, so [`claim`] returns a pending IPI before
//! any device's, and it is reserved in every row, so no source holds it
//! (`aia_encoding::lowest_free_eid`). One pending bit stands for every IPI sent
//! since the last claim; the handler does all the work an IPI can announce
//! (`interrupts::handle_ipi`). A device or a process that can write a file can
//! write this identity too, which costs its hart one such pass and decides
//! nothing.
//!
//! # Identities
//! Each hart's file has its own identity space, `1..=ids` (`KernelMmio::imsic`),
//! of which a source takes one from [`FIRST_DEVICE_EID`] on.
//! [`init_eid_storage`] allocates one EID row per CPU, a per-CPU slab sized from
//! the boot CPU count: entry `e` of CPU `c`'s row is identity `e`'s
//! `irq::SlotEntry` on that CPU, which names the source that takes the identity,
//! or is free. A source is a routed APLIC source or a message-signaled target,
//! which the entry anchors (its id is computed from the CPU and the identity,
//! `irq::message_id`). A source's route ([`route`]) or a target's mint
//! ([`alloc_message`]) takes the lowest free identity of its target CPU's row,
//! and its release ([`unroute`], [`free_message`]) frees it. A message-signaled
//! target is raised by a device's
//! write of its identity to its hart's file ([`message_address`]), with no APLIC
//! source between. Every identity of every file is enabled at
//! its hart's init ([`init_hart`]) and never disabled: an IMSIC enable bit is
//! reachable only through its own hart's CSRs, so masking is the APLIC's
//! (`setienum`/`clrienum`, MMIO any hart can write), and no route change needs a
//! cross-hart CSR write.
//!
//! An identity a release frees can still be pending in its file, from a
//! forward that preceded the release. Its claim finds the entry free and drops
//! it, or, once a later route has taken the identity, delivers once to that
//! source's receivers, which read their device's state as every driver does on
//! a delivery.
//!
//! # Probe
//! The kernel cannot read or write a supervisor-level domain's MSI address
//! configuration, so a domain the firmware did not configure, or configured
//! for other files, would forward to the wrong address and lose every line.
//! [`probe_domains`] therefore makes each admitted domain forward once to the
//! boot hart's file before any line is routed, with the AIA specification's
//! own means: it puts one source in Detached mode (`sourcecfg`'s source mode
//! 1, a source whose pending bit only software sets), or in Edge1 where
//! Detached does not read back, targets it at identity [`PROBE_EID`] of the
//! boot hart, enables it, and sets its pending bit through `setipnum`. In MSI
//! delivery mode a pending, enabled source of an enabled domain is forwarded
//! as a write to its target's file, so the identity's bit in the file's `eip`
//! registers is set within [`PROBE_WAIT_MS`], or the domain is refused. The
//! source is then disabled and made inactive, and the identity's pending bit
//! cleared.
//!
//! A forward seen proves that the domain is in MSI delivery mode and that its
//! MSI address configuration reaches the boot hart's supervisor-level file
//! from the hart index the kernel writes, as every route's target does. A
//! working domain refused would take a domain none of whose sources is
//! delegated to it or holds Detached or Edge1, or a forward slower than
//! [`PROBE_WAIT_MS`]. The probe does not check another hart's file: each is
//! placed by the same layout, which the boot checked against every hart's
//! reported file.
//!
//! # Level-sensitive sources
//! In MSI delivery mode the APLIC clears a source's pending bit when it forwards
//! it, and does not set it again while a level-sensitive source stays asserted
//! (AIA specification § 4.9.2). [`unmask`] therefore writes a level source's
//! number to `setipnum_le` after enabling it, which pends the source again only
//! if it is still asserted; a line held asserted across its receivers'
//! acknowledgements is delivered again, as on the x86-64 I/O APIC.
//!
//! # Locking
//! Every APLIC access is a single register write, with no read-modify-write, so
//! none takes a lock. [`DOMAINS`] is written only at Phase 5, before any other
//! CPU runs; a wake from a sleep programs them again from it
//! ([`resume_domains`], [`restore_route`]) while the boot hart alone runs. The per-id
//! routes ([`ROUTE_WORDS`]) are written only
//! by [`route`] and [`unroute`]; an EID-row entry is taken and freed only by
//! [`route`], [`unroute`], [`alloc_message`] and [`free_message`], and between
//! the two `irq` binds and unbinds the entry it reaches through [`slot_entry`]
//! (`irq::SlotEntry`), every store a `SeqCst` store. `irq` serialises all of
//! these under its routing lock; [`unmask`] runs under it too, and a delivery
//! reads the entry [`claim`] returns from its own hart's row lock-free, inside
//! that hart's delivery gate (`irq::DeliveryGate`).

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use boot_protocol::MAX_APLICS;

use super::aia_encoding::{
    APLIC_MAX_HART_INDEX, Claimed, Domain, DomainCheck, FIRST_DEVICE_EID, IMSIC_MAX_IDS, IPI_EID,
    SourceRoute, admit_domain, aplic_mode_is_level, aplic_msi_target, aplic_source_mode, claimed,
    domains_below, id_limit, imsic_ids_valid, imsic_reg_words, ipi_message, locate,
    lowest_free_eid,
};
use crate::irq::{Slot, SlotEntry};
use crate::mm::paging::phys_to_virt;

// ── APLIC registers ───────────────────────────────────────────────────────────

/// Domain configuration register.
const APLIC_DOMAINCFG: u64 = 0x0000;

/// `domaincfg` Interrupt Enable bit.
const DOMAINCFG_IE: u32 = 1 << 8;

/// `domaincfg` Delivery Mode bit: 1 selects MSI delivery.
const DOMAINCFG_DM: u32 = 1 << 2;

/// Writing a source number here sets its enable bit.
const APLIC_SETIENUM: u64 = 0x1EDC;

/// Writing a source number here clears its enable bit.
const APLIC_CLRIENUM: u64 = 0x1FDC;

/// `sourcecfg` source mode Detached: the source's wire is ignored and only
/// software sets its pending bit.
const SOURCE_MODE_DETACHED: u32 = 1;

/// `sourcecfg` source mode Edge1: a rising edge, or software, sets the pending
/// bit.
const SOURCE_MODE_EDGE1: u32 = 4;

/// Writing a source number here (little-endian) sets its pending bit, for a
/// level-sensitive source only while it is asserted.
const APLIC_SETIPNUM_LE: u64 = 0x2000;

/// Offset of source `source`'s `sourcecfg` register (sources from 1).
const fn sourcecfg_offset(source: u32) -> u64
{
    source as u64 * 4
}

/// Offset of source `source`'s `target` register (sources from 1).
const fn target_offset(source: u32) -> u64
{
    // A u32 source times 4 is below 2^34, so the sum does not wrap.
    0x3000u64.wrapping_add(source as u64 * 4)
}

// ── IMSIC indirect registers (through `siselect` / `sireg`) ──────────────────

/// `eidelivery`: 1 enables the file's delivery of interrupts to the hart.
const ISEL_EIDELIVERY: u64 = 0x70;

/// `eithreshold`: 0 admits every enabled identity.
const ISEL_EITHRESHOLD: u64 = 0x72;

/// First pending-bit register; on RV64 the `k`-th 64-bit one is `0x80 + 2k`.
const ISEL_EIP0: u64 = 0x80;

/// First enable-bit register; on RV64 the `k`-th 64-bit one is `0xC0 + 2k`.
const ISEL_EIE0: u64 = 0xC0;

// ── State ─────────────────────────────────────────────────────────────────────

/// An admitted APLIC domain in [`DOMAINS`] (`aia_encoding::Domain`).
struct DomainSlot
{
    base: AtomicU64,
    gsi_base: AtomicU32,
    sources: AtomicU32,
}

/// The admitted APLIC domains, `DOMAINS[..DOMAIN_COUNT]`, sorted by `gsi_base`
/// (module doc § Domains). Written only by [`init_bsp`] and [`probe_domains`],
/// at Phase 5 before any other CPU runs, so a `Relaxed` read after the boot
/// sees them.
static DOMAINS: [DomainSlot; MAX_APLICS] = [const {
    DomainSlot {
        base: AtomicU64::new(0),
        gsi_base: AtomicU32::new(0),
        sources: AtomicU32::new(0),
    }
}; MAX_APLICS];

/// Number of admitted domains in [`DOMAINS`].
static DOMAIN_COUNT: AtomicUsize = AtomicUsize::new(0);

/// The identity the boot probe's forward takes in the boot hart's file
/// (module doc § Probe): no line is routed and no target minted before Phase
/// 9, so every source's identity is free when the probe runs. It is not the
/// IPIs', whose pending bit the probe therefore neither reads nor clears.
const PROBE_EID: u32 = FIRST_DEVICE_EID;
const _: () = assert!(PROBE_EID != IPI_EID);

/// How long the boot probe waits for a domain's forward, in milliseconds.
const PROBE_WAIT_MS: u64 = 10;

/// Interrupt identities each IMSIC file implements (`1..=ids`); set by
/// [`init_eid_storage`].
static IMSIC_IDS: AtomicU32 = AtomicU32::new(0);

/// Base of the EID-row slab: `IMSIC_IDS + 1` entries per CPU (module doc
/// § Identities); set by [`init_eid_storage`].
static EID_ROWS: AtomicPtr<SlotEntry> = AtomicPtr::new(core::ptr::null_mut());

/// Base of the per-id routes (`SourceRoute::pack`), one word per id below
/// [`id_count`], 0 while unrouted; null before [`init_route_storage`]. A word
/// is written only by [`route`] and [`unroute`] under `irq`'s routing lock.
static ROUTE_WORDS: AtomicPtr<AtomicU64> = AtomicPtr::new(core::ptr::null_mut());

/// Number of words at [`ROUTE_WORDS`], stored before its base is published.
static ROUTE_WORD_COUNT: AtomicU32 = AtomicU32::new(0);

/// [`id_count`]: one past the highest id the domains admitted at [`init_bsp`]
/// cover, stored once there, before the probe can refuse any of them.
static ID_COUNT: AtomicU32 = AtomicU32::new(0);

/// The EID-row slab: one [`SlotEntry`] per identity (identity 0 included) per
/// CPU, the per-CPU element count set at boot from the IMSIC's identity count.
const EID_ROW_SLAB: crate::sched::PerCpuSlab =
    crate::sched::PerCpuSlab::of::<SlotEntry>("IMSIC_EID_ROWS");
const _: () = assert!(
    EID_ROW_SLAB
        .with_elems_per_cpu(IMSIC_MAX_IDS as usize + 1)
        .sized_at_every_width(),
    "IMSIC_EID_ROWS slab overflows"
);

// ── Initialisation ────────────────────────────────────────────────────────────

/// Allocate the per-CPU EID rows for `cpu_count` CPUs, each sized from the
/// IMSIC's identity count. Halts the boot when the bootloader reported no IMSIC
/// or an identity count outside the AIA specification's range. Called from
/// `init_ap_percpu_storage` (Phase 4, after `kernel_mmio` is captured), before
/// any interrupt is routed.
pub fn init_eid_storage(cpu_count: usize, allocator: &mut crate::mm::BuddyAllocator)
{
    let imsic = crate::platform::kernel_mmio().imsic;
    if imsic.base == 0 || !imsic_ids_valid(imsic.ids)
    {
        crate::fatal(
            "riscv64: no supervisor-level IMSIC reported, or its identity count is \
             outside 63..=2047",
        );
    }
    let row_len = imsic.ids as usize + 1;
    let base = crate::sched::alloc_per_cpu_slab::<SlotEntry>(
        EID_ROW_SLAB.with_elems_per_cpu(row_len),
        cpu_count,
        allocator,
    );
    IMSIC_IDS.store(imsic.ids, Ordering::Relaxed);
    EID_ROWS.store(base, Ordering::Release);
}

/// CPU `cpu`'s EID row, or `None` when `cpu` is past the boot CPU count or the
/// rows are not yet allocated.
fn eid_row(cpu: usize) -> Option<&'static [SlotEntry]>
{
    let cpu_count = crate::sched::CPU_COUNT.load(Ordering::Relaxed) as usize;
    let base = EID_ROWS.load(Ordering::Acquire);
    if cpu >= cpu_count || base.is_null()
    {
        return None;
    }
    let row_len = IMSIC_IDS.load(Ordering::Relaxed) as usize + 1;
    let start = cpu.checked_mul(row_len)?;
    // SAFETY: the slab holds `row_len` entries for each of the boot CPUs, and
    // `cpu` is below their count, so row `cpu` starts inside it.
    let row = unsafe { base.add(start) };
    // SAFETY: `row` is followed by `row_len` zero-initialised entries (an
    // atomic, for which zero is a valid value and a free slot) of the slab,
    // which is never freed.
    Some(unsafe { core::slice::from_raw_parts(row, row_len) })
}

/// CPU `cpu`'s device-identity slots, empty when it has none.
#[cfg(not(test))]
pub fn slots_of(cpu: usize) -> &'static [SlotEntry]
{
    eid_row(cpu)
        .and_then(|row| row.get(FIRST_DEVICE_EID as usize..))
        .unwrap_or(&[])
}

/// Halt the boot unless the hart with hart id `hart` can be an APLIC MSI target:
/// its id fits the `target` register's hart index, and its supervisor-level
/// file lies where the reported IMSIC layout places it. Every file the layout
/// places is in the direct map, which [`send_ipi`] writes it through: below the
/// RAM ceiling, or in a window Phase 3 maps
/// (`boot_protocol::layout::riscv_mmio_windows`).
fn require_hart_target(hart: u32)
{
    let message = ipi_message(&crate::platform::kernel_mmio().imsic, hart);
    if message.is_none() || hart > APLIC_MAX_HART_INDEX
    {
        crate::fatal(
            "riscv64: a hart id is past the APLIC target's hart index or outside the \
             IMSIC layout",
        );
    }
}

/// Bring up the APLIC domains: check that every hart implements Ssaia, then
/// admit each supervisor-level domain the bootloader reported whose window,
/// source count and ids pass `aia_encoding::admit_domain`, putting it in MSI
/// delivery mode with every source inactive and disabled, and keep the ones
/// that read back MSI delivery mode (module doc § Domains). A refused domain
/// is logged with the check ([`refuse`]); one refused after its window
/// passed is disabled ([`DomainCheck::disables`]). Halts the boot when AIA is missing
/// or no domain is admitted. The boot hart's IMSIC file is initialised later,
/// by [`init_hart`] once its per-CPU pointer is installed, as every other
/// hart's is, and the domains are probed after it ([`probe_domains`]).
///
/// # Safety
/// Once, on the BSP in supervisor mode with the direct map active and
/// interrupts disabled.
pub unsafe fn init_bsp()
{
    let km = crate::platform::kernel_mmio();
    if km.hart_caps & boot_protocol::HART_CAP_SSAIA == 0
    {
        crate::fatal("riscv64: Ssaia not advertised for every hart");
    }
    if km.aplics.dropped != 0
    {
        crate::kprintln!(
            warn: "aia: {} APLIC domains not reported limit={}",
            km.aplics.dropped,
            MAX_APLICS
        );
    }
    let mut first_refused = None;
    for reported in km.aplics.as_slice()
    {
        let count = domain_count();
        let admitted = admit_domain(
            reported,
            (0..count).map(domain),
            crate::arch::current::ROOT_IRQ_COUNT,
        )
        .and_then(|admitted| {
            // SAFETY: the domain's window was checked to hold every
            // register `bring_up` writes; the direct map covers them (Phase 3
            // maps them when they lie above the RAM ceiling). Interrupts are
            // disabled (caller contract).
            if unsafe { bring_up(admitted) }
            {
                Ok(admitted)
            }
            else
            {
                Err(DomainCheck::MsiMode)
            }
        });
        match admitted
        {
            Ok(admitted) => insert_domain(admitted),
            Err(check) =>
            {
                if check.disables()
                {
                    // SAFETY: the window passed its check, so `domaincfg`,
                    // at offset 0, lies in it; the direct map covers it as it
                    // does an admitted domain's. Interrupts are disabled
                    // (caller contract).
                    unsafe { aplic_write(reported.base, APLIC_DOMAINCFG, 0) };
                }
                refuse(
                    Domain {
                        base: reported.base,
                        gsi_base: reported.gsi_base,
                        sources: reported.sources,
                    },
                    check,
                );
                first_refused.get_or_insert((reported.base, check));
            }
        }
    }
    if domain_count() == 0
    {
        no_usable_domain(first_refused);
    }
    ID_COUNT.store(id_limit(domain_count(), domain), Ordering::Relaxed);
    for index in 0..domain_count()
    {
        let admitted = domain(index);
        crate::kprintln!(
            "aia: APLIC domain index={index} gsi-base={} sources={}",
            admitted.gsi_base,
            admitted.sources
        );
        // A physical address goes to the serial port alone
        // (core/kernel/docs/cross-boundary-disclosure.md § Kernel console
        // diagnostics).
        crate::kprintln_serial!("aia: APLIC domain index={index} base={:#x}", admitted.base);
    }
    crate::kprintln!(
        "aia: IMSIC {} identities per hart",
        IMSIC_IDS.load(Ordering::Relaxed)
    );
}

/// Put the admitted domain `admitted` in MSI delivery mode with every source
/// disabled and inactive, then enable it; false, with the domain left
/// disabled, when it does not read back MSI delivery mode.
///
/// # Safety
/// The domain's window holds every register of its sources and lies in the
/// direct map; interrupts are disabled.
unsafe fn bring_up(admitted: Domain) -> bool
{
    let base = admitted.base;
    // SAFETY: caller contract: `domaincfg` lies in the window.
    unsafe { aplic_write(base, APLIC_DOMAINCFG, DOMAINCFG_DM) };
    for source in 1..=admitted.sources
    {
        // SAFETY: as for `domaincfg`: `clrienum` lies in the window.
        unsafe { aplic_write(base, APLIC_CLRIENUM, source) };
        // SAFETY: `source` is one of the domain's, whose `sourcecfg`
        // registers the window holds (caller contract).
        unsafe { aplic_write(base, sourcecfg_offset(source), 0) };
    }
    // SAFETY: as for the first `domaincfg` write.
    unsafe { aplic_write(base, APLIC_DOMAINCFG, DOMAINCFG_IE | DOMAINCFG_DM) };
    if aplic_read(base, APLIC_DOMAINCFG) & DOMAINCFG_DM == 0
    {
        // SAFETY: as for the first `domaincfg` write.
        unsafe { aplic_write(base, APLIC_DOMAINCFG, 0) };
        return false;
    }
    true
}

/// Bring every usable domain up again on the wake from a sleep, over which the domains
/// may have lost their state: MSI delivery mode, every source disabled and inactive
/// ([`bring_up`]). The routed sources follow ([`restore_route`]). Halts naming the
/// domain when one does not take the mode it took at boot. The firmware restores what
/// only it can write, the delegation and the MSI address configuration, before it
/// resumes the hart.
///
/// # Safety
/// S-mode with interrupts disabled and every other hart stopped, after the boot.
#[cfg(not(test))]
pub unsafe fn resume_domains()
{
    for index in 0..domain_count()
    {
        let resumed = domain(index);
        // SAFETY: an admitted domain's window holds its sources' registers and lies
        // in the direct map; interrupts are disabled (contract). A domain the probe
        // refused has no source, and keeps forwarding none.
        if !unsafe { bring_up(resumed) }
        {
            crate::fatal_args(format_args!(
                "aia: an APLIC domain lost MSI delivery mode over the sleep gsi-base={}",
                resumed.gsi_base
            ));
        }
    }
}

/// Log the refusal of `refused` for failing `check`: its id range and the
/// check as a log line, its window's physical base on the serial port alone
/// (core/kernel/docs/cross-boundary-disclosure.md § Kernel console
/// diagnostics).
fn refuse(refused: Domain, check: DomainCheck)
{
    crate::kprintln!(
        warn: "aia: APLIC domain refused gsi-base={} sources={} check={}",
        refused.gsi_base,
        refused.sources,
        check.name()
    );
    crate::kprintln_serial!(
        "aia: APLIC domain refused gsi-base={} base={:#x}",
        refused.gsi_base,
        refused.base
    );
}

/// Halt the boot with no usable APLIC domain, naming `first_refused`'s base and
/// check when a domain was reported.
fn no_usable_domain(first_refused: Option<(u64, DomainCheck)>) -> !
{
    match first_refused
    {
        Some((base, check)) => crate::fatal_args(format_args!(
            "riscv64: no usable supervisor-level APLIC domain base={base:#x} check={}",
            check.name()
        )),
        None => crate::fatal("riscv64: no supervisor-level APLIC domain reported"),
    }
}

/// Number of admitted domains.
fn domain_count() -> usize
{
    DOMAIN_COUNT.load(Ordering::Relaxed)
}

/// Admitted domain `index`, below [`domain_count`].
fn domain(index: usize) -> Domain
{
    DOMAINS.get(index).map_or(
        Domain {
            base: 0,
            gsi_base: 0,
            sources: 0,
        },
        |slot| Domain {
            base: slot.base.load(Ordering::Relaxed),
            gsi_base: slot.gsi_base.load(Ordering::Relaxed),
            sources: slot.sources.load(Ordering::Relaxed),
        },
    )
}

/// Write `value` into slot `index` of [`DOMAINS`].
fn store_domain(index: usize, value: Domain)
{
    if let Some(slot) = DOMAINS.get(index)
    {
        slot.base.store(value.base, Ordering::Relaxed);
        slot.gsi_base.store(value.gsi_base, Ordering::Relaxed);
        slot.sources.store(value.sources, Ordering::Relaxed);
    }
}

/// Insert `admitted` into [`DOMAINS`] at its place in `gsi_base` order. At
/// most `MAX_APLICS` domains are reported, so there is room.
fn insert_domain(admitted: Domain)
{
    let count = domain_count();
    let at = domains_below(count, domain, admitted.gsi_base);
    // At most MAX_APLICS domains, so neither sum wraps.
    for index in (at..count).rev()
    {
        store_domain(index.wrapping_add(1), domain(index));
    }
    store_domain(at, admitted);
    DOMAIN_COUNT.store(count.wrapping_add(1), Ordering::Relaxed);
}

/// Probe each admitted domain (module doc § Probe): make it forward one source
/// to identity [`PROBE_EID`] of the executing hart's file and wait up to
/// [`PROBE_WAIT_MS`] for it. A domain whose forward does not arrive is logged
/// and refused: it keeps its place with no sources, so it implements no id.
/// Halts the boot when no domain is left, naming the first refused one.
///
/// # Safety
/// Once, on the BSP after [`init_bsp`] and its own [`init_hart`], with
/// interrupts disabled, before any line is routed or message target minted;
/// `hart` is the BSP's hart id.
pub unsafe fn probe_domains(hart: u32)
{
    // `init_hart` checked that the hart fits a target's hart index.
    let Some(target) = aplic_msi_target(hart, PROBE_EID)
    else
    {
        return;
    };
    let timebase = super::timer::checked_timebase_freq();
    let wait = (timebase / 1000).saturating_mul(PROBE_WAIT_MS).max(1);
    let mut first_refused = None;
    let mut usable = 0usize;
    for index in 0..domain_count()
    {
        let probed = domain(index);
        // SAFETY: an admitted domain's window holds its sources' registers and
        // lies in the direct map; the caller contract gives the rest.
        if unsafe { probe(probed, target, wait) }
        {
            usable = usable.saturating_add(1);
        }
        else
        {
            refuse(probed, DomainCheck::Probe);
            first_refused.get_or_insert((probed.base, DomainCheck::Probe));
            store_domain(
                index,
                Domain {
                    sources: 0,
                    ..probed
                },
            );
        }
    }
    if usable == 0
    {
        no_usable_domain(first_refused);
    }
}

/// Make `probed` forward one of its sources to `target` (identity
/// [`PROBE_EID`] of the executing hart's file) and report whether the
/// identity's pending bit is set within `wait` ticks of the `time` CSR. The
/// source, and the identity's pending bit, are cleared after.
///
/// # Safety
/// As for [`probe_domains`]; `probed`'s window holds its sources' registers
/// and lies in the direct map.
unsafe fn probe(probed: Domain, target: u32, wait: u64) -> bool
{
    let base = probed.base;
    // SAFETY: caller contract.
    let Some(source) =
        (1..=probed.sources).find(|&source| unsafe { hold_probe_mode(base, source) })
    else
    {
        return false;
    };
    // SAFETY: caller contract: the source's `target` lies in the window.
    unsafe { aplic_write(base, target_offset(source), target) };
    // SAFETY: caller contract: `setienum` lies in the window.
    unsafe { aplic_write(base, APLIC_SETIENUM, source) };
    // SAFETY: caller contract: `setipnum_le` lies in the window.
    unsafe { aplic_write(base, APLIC_SETIPNUM_LE, source) };
    let start = super::timer::read_time();
    let seen = loop
    {
        // SAFETY: caller contract: S-mode on a hart whose file `init_hart`
        // initialised, interrupts disabled.
        if unsafe { imsic_pending(PROBE_EID) }
        {
            break true;
        }
        if super::timer::read_time().wrapping_sub(start) > wait
        {
            break false;
        }
        core::hint::spin_loop();
    };
    // SAFETY: as above: `clrienum` lies in the window.
    unsafe { aplic_write(base, APLIC_CLRIENUM, source) };
    // SAFETY: as above. An inactive source's pending and enable bits read as
    // zero, so the domain keeps nothing of the probe.
    unsafe { aplic_write(base, sourcecfg_offset(source), 0) };
    // SAFETY: as above: the source's `target` lies in the window.
    unsafe { aplic_write(base, target_offset(source), 0) };
    // SAFETY: caller contract: S-mode on a hart whose file `init_hart`
    // initialised, interrupts disabled; PROBE_EID is an identity of it.
    unsafe { imsic_clear_pending(PROBE_EID) };
    seen
}

/// Put `source` of the domain at `base` in Detached mode, or in Edge1 where
/// Detached does not read back; false, the source left inactive, when neither
/// holds (a source not delegated to the domain reads back 0).
///
/// # Safety
/// The domain's window holds `source`'s `sourcecfg` and lies in the direct map.
unsafe fn hold_probe_mode(base: u64, source: u32) -> bool
{
    for mode in [SOURCE_MODE_DETACHED, SOURCE_MODE_EDGE1]
    {
        // SAFETY: caller contract.
        unsafe { aplic_write(base, sourcecfg_offset(source), mode) };
        if aplic_read(base, sourcecfg_offset(source)) == mode
        {
            return true;
        }
    }
    // SAFETY: caller contract.
    unsafe { aplic_write(base, sourcecfg_offset(source), 0) };
    false
}

/// Allocate the per-id route words for the ids the admitted domains cover
/// ([`id_count`]), zero-filled, from the boot allocator. Halts the boot when no
/// run of pages is long enough (`sched::alloc_zeroed_slab`). Called once on the
/// BSP at Phase 5, right after [`init_bsp`], before any line is routed; the
/// words live for the kernel's lifetime.
pub fn init_route_storage(allocator: &mut crate::mm::BuddyAllocator)
{
    let count = id_count();
    // At most ROOT_IRQ_COUNT (32768) words, so the byte count does not saturate.
    let bytes = (count as usize).saturating_mul(core::mem::size_of::<AtomicU64>());
    let base = crate::sched::alloc_zeroed_slab::<AtomicU64>(bytes, allocator, "APLIC_ROUTE_WORDS");
    ROUTE_WORD_COUNT.store(count, Ordering::Relaxed);
    ROUTE_WORDS.store(base, Ordering::Release);
}

/// The per-id route words, empty before [`init_route_storage`].
fn route_words() -> &'static [AtomicU64]
{
    let base = ROUTE_WORDS.load(Ordering::Acquire);
    if base.is_null()
    {
        return &[];
    }
    let count = ROUTE_WORD_COUNT.load(Ordering::Relaxed) as usize;
    // SAFETY: init_route_storage allocated at least `count` zero-filled words at
    // `base` and stored `count` before publishing `base` (Release, paired with
    // the Acquire above); zero is a valid AtomicU64, and the words are never
    // freed.
    unsafe { core::slice::from_raw_parts(base, count) }
}

/// Initialise the executing hart's supervisor-level IMSIC file: delivery off,
/// threshold 0, every identity's pending bit cleared and enable bit set
/// (module doc § Identities), then delivery on. `hart` is the executing hart's
/// hart id, checked here to be a valid APLIC MSI target (the boot halts
/// otherwise), whose file the direct map covers. An IPI sent before the pending
/// bits are cleared would be lost: a hart is sent one only once it has announced
/// itself online, which it does after this. Its first access to the AIA CSRs is
/// the recovering probe `cpu::imsic_csrs_reachable`, so a hart whose firmware
/// keeps `siselect`, `sireg` or `stopei` from S-mode (`mstateen0.CSRIND` or
/// `mstateen0.IMSIC` clear) halts the boot with a message naming them.
///
/// # Safety
/// On the hart `hart` names, in supervisor mode with interrupts disabled (the
/// `siselect`/`sireg` pairs must not be split by a trap), after
/// [`init_eid_storage`], and after the hart's `stvec` is installed, `sscratch`
/// is cleared and its per-CPU pointer is installed (the probe's recovery runs
/// on that trap path).
pub unsafe fn init_hart(hart: u32)
{
    require_hart_target(hart);
    // SAFETY: caller contract: S-mode on a hart with Ssaia (`init_bsp` checked
    // every hart), interrupts disabled, the trap path and per-CPU pointer
    // installed.
    if !unsafe { super::cpu::imsic_csrs_reachable() }
    {
        crate::fatal("AIA: siselect, sireg or stopei not accessible from S-mode");
    }
    let words = imsic_reg_words(IMSIC_IDS.load(Ordering::Relaxed)) as usize;
    // The k-th 64-bit pending and enable registers, every second select on RV64.
    let selects = (ISEL_EIP0..)
        .step_by(2)
        .zip((ISEL_EIE0..).step_by(2))
        .take(words);
    // SAFETY: caller contract; `eidelivery` is a register Ssaia defines for
    // every file.
    unsafe { imsic_write(ISEL_EIDELIVERY, 0) };
    // SAFETY: caller contract; `eithreshold` is a register Ssaia defines for
    // every file.
    unsafe { imsic_write(ISEL_EITHRESHOLD, 0) };
    for (eip, eie) in selects
    {
        // SAFETY: caller contract; `eip` is one of the `words` pending-bit
        // registers Ssaia defines for a file of this identity count.
        unsafe { imsic_write(eip, 0) };
        // SAFETY: caller contract; `eie` is one of the `words` enable-bit
        // registers Ssaia defines for a file of this identity count.
        unsafe { imsic_write(eie, u64::MAX) };
    }
    // SAFETY: as for the first `eidelivery` write.
    unsafe { imsic_write(ISEL_EIDELIVERY, 1) };
}

// ── Routing ───────────────────────────────────────────────────────────────────

/// One past the highest interrupt id an admitted domain covers (ids
/// `0..id_count()`, id 0 never a line), fixed by [`init_bsp`] (`ID_COUNT`):
/// it sizes the routing table and the route words. A domain the probe later
/// refuses keeps its ids in the count, unrouted. Zero before [`init_bsp`].
pub fn id_count() -> u32
{
    ID_COUNT.load(Ordering::Relaxed)
}

/// The register window base and source of interrupt id `id`, or `None` when
/// no usable domain implements it (`aia_encoding::locate`).
fn locate_id(id: u32) -> Option<(u64, u32)>
{
    let (index, source) = locate(domain_count(), domain, id)?;
    Some((domain(index).base, source))
}

/// The route word of id `id` and the base and source it names, or `None` when
/// no usable domain implements `id`.
fn route_word(id: u32) -> Option<(&'static AtomicU64, u64, u32)>
{
    let (base, source) = locate_id(id)?;
    Some((route_words().get(id as usize)?, base, source))
}

/// The CPU and identity a new source takes: a CPU with a free identity, the boot
/// CPU first for a line (`irq::line_target_cpu`) and the next in turn for a
/// message target (`irq::next_target_cpu`), and that CPU's lowest free identity,
/// whose row entry is then set to `slot`. `None` when no CPU has a free identity.
fn take_identity(slot: Slot) -> Option<crate::irq::Target>
{
    let has_free = |cpu: usize| eid_row(cpu).and_then(lowest_free_eid).is_some();
    let cpu = match slot
    {
        Slot::Line(_) => crate::irq::line_target_cpu(has_free),
        Slot::Free | Slot::Unbound | Slot::Bound(_) => crate::irq::next_target_cpu(has_free),
    }?;
    let row = eid_row(cpu)?;
    let eid = lowest_free_eid(row)?;
    row.get(eid as usize)?.store(slot);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a CPU index is below MAX_CPUS, which u32 holds"
    )]
    let cpu = cpu as u32;
    Some(crate::irq::Target { cpu, slot: eid })
}

/// The row entry of identity `target`, or `None` when its CPU is past the boot
/// CPUs or the identity is not a source's: below [`FIRST_DEVICE_EID`], or past
/// the file's identities.
pub fn slot_entry(target: crate::irq::Target) -> Option<&'static SlotEntry>
{
    if target.slot < FIRST_DEVICE_EID
    {
        return None;
    }
    eid_row(target.cpu as usize)?.get(target.slot as usize)
}

/// Free identity `target`: its row entry becomes free.
fn release_identity(target: crate::irq::Target)
{
    if let Some(entry) = slot_entry(target)
    {
        entry.store(Slot::Free);
    }
}

/// Route interrupt id `id`, leaving its source disabled: pick its target CPU
/// (the boot CPU, or another when that has no free identity,
/// `irq::line_target_cpu`), take that CPU's lowest free identity, and program
/// the source's mode, in the domain that implements it, from the `SYS_IRQ_REGISTER` word `mode` and its target.
/// Unmasking ([`unmask`]) enables it. Returns the CPU and identity.
///
/// # Errors
/// `NoSuchLine` for an id no usable domain implements; `Exhausted` when no
/// CPU has a free identity.
///
/// Called under `irq`'s routing lock, after [`init_route_storage`], for an id
/// that is not routed.
pub fn route(id: u32, mode: u32) -> Result<crate::irq::Target, crate::irq::RouteError>
{
    let Some((word, base, source)) = route_word(id)
    else
    {
        return Err(crate::irq::RouteError::NoSuchLine);
    };
    let taken = take_identity(Slot::Line(id)).ok_or(crate::irq::RouteError::Exhausted)?;
    // SAFETY: `take_identity` returns a CPU with a row, so below CPU_COUNT; the
    // hart id slab is read-only after boot.
    let hart = unsafe { crate::percpu::apic_id_for(taken.cpu as usize) };
    // Every hart was checked a valid target at its init.
    let Some(target) = aplic_msi_target(hart, taken.slot)
    else
    {
        release_identity(taken);
        return Err(crate::irq::RouteError::Exhausted);
    };
    let source_mode = aplic_source_mode(mode);
    let route = SourceRoute {
        cpu: taken.cpu,
        eid: taken.slot,
        level: aplic_mode_is_level(source_mode),
    };
    word.store(route.pack(), Ordering::Relaxed);
    // SAFETY: `route_word` gave the base of an admitted domain and a source of it.
    unsafe { program_source(base, source, source_mode, target) };
    Ok(taken)
}

/// Program `source` of the domain at `base`: disabled, in `source_mode`, to the MSI
/// target `target`.
///
/// # Safety
/// `base` is an admitted domain's, which implements `source`.
unsafe fn program_source(base: u64, source: u32, source_mode: u32, target: u32)
{
    // SAFETY: `clrienum` lies in the window of the domain init_bsp admitted.
    unsafe { aplic_write(base, APLIC_CLRIENUM, source) };
    // SAFETY: a source the domain implements has its registers in the window
    // init_bsp checked.
    unsafe { aplic_write(base, sourcecfg_offset(source), source_mode) };
    // SAFETY: as for `sourcecfg`: the source is implemented.
    unsafe { aplic_write(base, target_offset(source), target) };
}

/// Program routed id `id`'s source again as [`route`] did, disabled, from the route it
/// kept and the `SYS_IRQ_ROUTE` word `mode` the line was routed in. An unrouted id's
/// source is left inactive.
///
/// Called under `irq`'s routing lock, on the wake from a sleep, after
/// [`resume_domains`].
#[cfg(not(test))]
pub fn restore_route(id: u32, mode: u32)
{
    let Some((word, base, source)) = route_word(id)
    else
    {
        return;
    };
    let Some(route) = SourceRoute::unpack(word.load(Ordering::Relaxed))
    else
    {
        return;
    };
    // SAFETY: `route` recorded a CPU below CPU_COUNT; the hart id slab is read-only
    // after boot.
    let hart = unsafe { crate::percpu::apic_id_for(route.cpu as usize) };
    if let Some(target) = aplic_msi_target(hart, route.eid)
    {
        // SAFETY: `route_word` gave the base of an admitted domain and a source of it.
        unsafe { program_source(base, source, aplic_source_mode(mode), target) };
    }
}

/// Release id `id`'s route: disable its source, make it inactive, and free its
/// identity, whose row entry is cleared with a `SeqCst` store
/// (`irq::SlotEntry`), so `irq` can then wait out a delivery on that CPU that
/// read the id from it (module doc § Identities on a forward still pending).
/// An unrouted id's source is only disabled.
///
/// Called under `irq`'s routing lock.
pub fn unroute(id: u32)
{
    let Some((route_word, base, source)) = route_word(id)
    else
    {
        return;
    };
    // SAFETY: `clrienum` lies in the window of the domain init_bsp admitted.
    unsafe { aplic_write(base, APLIC_CLRIENUM, source) };
    // SAFETY: a source the domain implements has its registers in the window
    // init_bsp checked.
    unsafe { aplic_write(base, sourcecfg_offset(source), 0) };
    let word = route_word.swap(0, Ordering::Relaxed);
    if let Some(route) = SourceRoute::unpack(word)
    {
        release_identity(crate::irq::Target {
            cpu: route.cpu,
            slot: route.eid,
        });
    }
}

/// Take an identity for a new message-signaled target: the next CPU in turn
/// with a free one, and its lowest free identity (module doc § Identities),
/// whose row entry is left `irq::Slot::Unbound`. The identity is enabled in its
/// file from the hart's init, so the target is deliverable once a device writes
/// the message [`message_address`] gives.
///
/// # Errors
/// `Exhausted` when no CPU has a free identity.
///
/// Called under `irq`'s routing lock.
pub fn alloc_message() -> Result<crate::irq::Target, crate::irq::RouteError>
{
    let target = take_identity(Slot::Unbound).ok_or(crate::irq::RouteError::Exhausted)?;
    // The row entry is visible before this hart's later device writes, as a
    // route's is before its APLIC programming.
    mmio::dma_to_mmio_barrier();
    Ok(target)
}

/// Free the identity of the message-signaled target on `target`, whose row
/// entry no binding holds (module doc § Identities on a write still pending).
///
/// Called under `irq`'s routing lock.
pub fn free_message(target: crate::irq::Target)
{
    release_identity(target);
}

/// The physical address a device writes `target`'s identity to: the
/// `seteipnum_le` register at the start of its hart's supervisor-level IMSIC file
/// (`ImsicLayout::s_file_address`). `None` when the CPU index is past the boot
/// CPUs or the layout places no file for its hart.
#[must_use]
pub fn message_address(target: crate::irq::Target) -> Option<u64>
{
    let cpu = target.cpu as usize;
    if cpu >= crate::sched::CPU_COUNT.load(Ordering::Relaxed) as usize
    {
        return None;
    }
    // SAFETY: `cpu` is below CPU_COUNT; the hart id slab is read-only after boot.
    let hart = unsafe { crate::percpu::apic_id_for(cpu) };
    crate::platform::kernel_mmio()
        .imsic
        .s_file_address(u64::from(hart))
}

/// Disable id `id`'s source at its APLIC domain (`clrienum`); an id no usable
/// domain implements is ignored. The write is ordered after this hart's earlier memory
/// writes, so a delivery's marking of its bindings owing precedes its mask at
/// the APLIC (`irq::unmask_settled`), and before its later memory writes, so
/// the mask precedes the delivery's signals and its exit from its CPU's
/// delivery gate: an acknowledgement made after a receiver saw a signal, or
/// after `irq::register` waited out the delivery, cannot have its `setienum`
/// reach the APLIC ahead of this `clrienum`.
pub fn mask(id: u32)
{
    if let Some((base, source)) = locate_id(id)
    {
        // SAFETY: an implemented source; the register lies in the checked window.
        unsafe { aplic_write(base, APLIC_CLRIENUM, source) };
        // `fence o,w`: the APLIC write above is performed before this hart's
        // later memory writes.
        // SAFETY: the fence has no operands and changes no register or memory;
        // it is left without `nomem` so the compiler keeps later stores after
        // it.
        unsafe { core::arch::asm!("fence o,w", options(nostack, preserves_flags)) };
    }
}

/// Enable routed id `id`'s source at its APLIC domain (`setienum`), then, for
/// a level-sensitive source, pend it again if it is still asserted (module doc
/// § Level-sensitive sources). An unrouted id is left disabled. The writes
/// are ordered before this hart's later memory reads, so the caller's read of
/// the line's owing mask after the unmask (`irq::unmask_settled`) follows the
/// enable at the APLIC.
///
/// Called under `irq`'s routing lock.
pub fn unmask(id: u32)
{
    let Some((word, base, source)) = route_word(id)
    else
    {
        return;
    };
    let Some(route) = SourceRoute::unpack(word.load(Ordering::Relaxed))
    else
    {
        return;
    };
    // SAFETY: an implemented source; the register lies in the checked window.
    unsafe { aplic_write(base, APLIC_SETIENUM, source) };
    if route.level
    {
        // SAFETY: as for `setienum`: the register lies in the checked window.
        unsafe { aplic_write(base, APLIC_SETIPNUM_LE, source) };
    }
    // `fence o,r`: the APLIC writes above are performed before this hart's
    // later memory reads.
    // SAFETY: the fence has no operands and changes no register or memory; it
    // is left without `nomem` so the compiler keeps later loads after it.
    unsafe { core::arch::asm!("fence o,r", options(nostack, preserves_flags)) };
}

/// Send an IPI to the online hart whose hart id is `hart`: a store of
/// [`IPI_EID`] to the `seteipnum_le` register of its supervisor-level file.
///
/// The caller's earlier memory accesses (a run-queue link, a shootdown request)
/// are visible to the target before the interrupt is: each file is a device of
/// its own, before a store to which the AIA specification asks for a FENCE
/// (§ Interprocessor Interrupts), and a data fence (`fence rw, rw`, a `SeqCst`
/// fence) does not order a device output, so the send issues `fence rw, o`.
/// The file sets the pending bit after the store, at a time the specification
/// leaves open, and the bit stays set until the target claims it.
pub fn send_ipi(hart: u32)
{
    let Some((file, eid)) = ipi_message(&crate::platform::kernel_mmio().imsic, hart)
    else
    {
        // Every hart was checked to have a file at its init.
        crate::fatal("send_ipi: the IMSIC layout places no file for the hart");
    };
    let register = phys_to_virt(file) as *mut u32;
    // SAFETY: the fence orders memory and device accesses only and changes no
    // register; without `nomem` the compiler keeps the caller's earlier
    // accesses ahead of it.
    unsafe { core::arch::asm!("fence rw, o", options(nostack, preserves_flags)) };
    // SAFETY: the direct map covers the file's page (`require_hart_target`, at
    // the hart's init), whose offset 0 is the naturally aligned 32-bit
    // `seteipnum_le`; a write of an implemented identity sets its pending bit
    // and changes nothing else. A volatile write is not elided.
    unsafe { core::ptr::write_volatile(register, eid.to_le()) };
}

/// An external interrupt [`claim`] took.
pub enum Claim
{
    /// One or more IPIs ([`send_ipi`]).
    Ipi,
    /// A source's, with its entry in the hart's row, which
    /// `irq::dispatch_device_irq` reads inside the hart's delivery gate. A free
    /// entry is returned too (module doc § Identities).
    Device(&'static SlotEntry),
}

/// Claim the executing hart's highest-priority pending identity (`stopei`), an
/// IPI ahead of any source's; `None` when nothing was pending.
///
/// The claim of an IPI is performed before the caller's later memory reads, so
/// those reads find what each IPI it took announces, and an IPI it did not take
/// is pending still. A CSR access is not ordered with a memory access except by
/// a FENCE, which orders a CSR read as a device input and a CSR write as a
/// device output (the Zicsr extension § CSR Access Ordering). The claim is
/// both: a read that saw the pending bit, which follows the sender's stores
/// (`fence rw, o` in [`send_ipi`]), and a write that clears it. With the read
/// alone ordered, the clear could be performed after the caller's reads and
/// take an IPI whose request they had missed. So the fence is `fence io, r`.
///
/// Called from the supervisor external-interrupt trap.
pub fn claim() -> Option<Claim>
{
    match claimed(imsic_claim())
    {
        Claimed::Nothing => None,
        Claimed::Ipi =>
        {
            // SAFETY: the fence orders device and memory accesses only and
            // changes no register; without `nomem` the compiler keeps the
            // caller's later reads behind it.
            unsafe { core::arch::asm!("fence io, r", options(nostack, preserves_flags)) };
            Some(Claim::Ipi)
        }
        Claimed::Device(eid) => slot_entry(crate::irq::Target {
            cpu: super::cpu::current_cpu(),
            slot: eid,
        })
        .map(Claim::Device),
    }
}

// ── Register access ───────────────────────────────────────────────────────────

/// Read the register at `offset` of the APLIC domain whose window is at
/// `base`.
fn aplic_read(base: u64, offset: u64) -> u32
{
    let vaddr = phys_to_virt(base.wrapping_add(offset));
    // SAFETY: every caller passes an admitted domain's base, whose window lies
    // in the direct map, and a register inside it (a constant offset, or a
    // source's register below its source count); a volatile read is not
    // elided or reordered by the compiler.
    unsafe { core::ptr::read_volatile(vaddr as *const u32) }
}

/// Write `val` to the register at `offset` of the APLIC domain whose window is
/// at `base`, ordered after this hart's earlier memory writes (a route's
/// EID-row entry is visible before the source can be forwarded, and a
/// delivery's owing marking before its mask) and before its later MMIO stores.
///
/// # Safety
/// The direct map must be active, `base` must be a window [`init_bsp`]
/// checked, and `offset` must name a register inside it.
unsafe fn aplic_write(base: u64, offset: u64, val: u32)
{
    let vaddr = phys_to_virt(base.wrapping_add(offset));
    mmio::dma_to_mmio_barrier();
    // SAFETY: caller contract; a volatile write is not elided or reordered by
    // the compiler.
    unsafe { core::ptr::write_volatile(vaddr as *mut u32, val) };
    mmio::mmio_to_mmio_barrier();
}

/// Write `value` to the executing hart's IMSIC indirect register `select`.
///
/// # Safety
/// Supervisor mode on a hart with Ssaia, with interrupts disabled so no trap
/// changes `siselect` between the two writes; `select` names a register the
/// file implements.
unsafe fn imsic_write(select: u64, value: u64)
{
    // SAFETY: caller contract. `csrw siselect` (CSR 0x150) selects the
    // register and `csrw sireg` (CSR 0x151) writes it; both are per-hart
    // S-mode CSRs, touch no memory, and clobber nothing but the CSRs.
    unsafe {
        core::arch::asm!(
            "csrw 0x150, {select}",
            "csrw 0x151, {value}",
            select = in(reg) select,
            value = in(reg) value,
            options(nostack, nomem, preserves_flags),
        );
    }
}

/// The executing hart's `eip` register holding identity `eid`'s pending bit,
/// and the bit's mask in it.
const fn eip_bit(eid: u32) -> (u64, u64)
{
    // An identity is at most IMSIC_MAX_IDS, so its register is one of the 32
    // the file has and the select does not wrap.
    (
        ISEL_EIP0.wrapping_add((eid as u64 / 64).wrapping_mul(2)),
        1u64.wrapping_shl(eid % 64),
    )
}

/// Whether identity `eid` is pending in the executing hart's file.
///
/// # Safety
/// As for [`imsic_write`]; `eid` is an identity the file implements.
unsafe fn imsic_pending(eid: u32) -> bool
{
    let (select, bit) = eip_bit(eid);
    let value: u64;
    // SAFETY: caller contract. `csrw siselect` selects the register and
    // `csrr sireg` reads it; per-hart S-mode CSRs that touch no memory.
    unsafe {
        core::arch::asm!(
            "csrw 0x150, {select}",
            "csrr {value}, 0x151",
            select = in(reg) select,
            value = out(reg) value,
            options(nostack, nomem, preserves_flags),
        );
    }
    value & bit != 0
}

/// Clear identity `eid`'s pending bit in the executing hart's file.
///
/// # Safety
/// As for [`imsic_pending`].
unsafe fn imsic_clear_pending(eid: u32)
{
    let (select, bit) = eip_bit(eid);
    // SAFETY: caller contract. `csrw siselect` selects the register and
    // `csrc sireg` clears the bit in it alone; per-hart S-mode CSRs that touch
    // no memory.
    unsafe {
        core::arch::asm!(
            "csrw 0x150, {select}",
            "csrc 0x151, {bit}",
            select = in(reg) select,
            bit = in(reg) bit,
            options(nostack, nomem, preserves_flags),
        );
    }
}

/// Claim the executing hart's top pending identity through `stopei` and
/// return the value read, 0 when none is pending (`aia_encoding::claimed`).
fn imsic_claim() -> u64
{
    let top: u64;
    // SAFETY: `csrrw rd, stopei, zero` (CSR 0x15C) reads the top pending
    // identity of this hart's supervisor file and clears its pending bit; a
    // per-hart S-mode CSR that touches no memory and clobbers only `rd`. The
    // kernel runs in S-mode on harts init_bsp checked for Ssaia.
    unsafe {
        core::arch::asm!(
            "csrrw {0}, 0x15C, zero",
            out(reg) top,
            options(nostack, nomem, preserves_flags),
        );
    }
    top
}
