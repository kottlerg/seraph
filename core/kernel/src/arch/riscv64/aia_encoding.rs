// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/aia_encoding.rs

//! RISC-V Advanced Interrupt Architecture register-map arithmetic: the APLIC
//! and IMSIC bounds the specification sets, the admission of an APLIC domain
//! and the location of an interrupt id among the admitted ones, the APLIC
//! source modes and MSI targets, the IMSIC register count and EID rows, the IPI
//! message and the claimed identity, and the routed-source word (`aia` drives the controllers with them);
//! and the bring-up of a domain over the access to its registers it is given ([`DomainRegisters`]).
//!
//! No dependency on the rest of the arch module.

use core::sync::atomic::{AtomicU64, Ordering};

use boot_protocol::MAX_APLICS;

/// Largest APLIC interrupt source the RISC-V Advanced Interrupt Architecture
/// allows (sources 1..=1023; source 0 is reserved).
pub(super) const APLIC_MAX_SOURCES: u32 = 1023;

/// Smallest APLIC domain register window: the 16 KiB of its registers, which
/// Phase 3 maps. A reported window below it is refused.
pub(super) const APLIC_MIN_WINDOW: u64 = boot_protocol::layout::APLIC_REGISTERS_SIZE;

/// Domain configuration register.
const APLIC_DOMAINCFG: u64 = 0x0000;

/// `domaincfg` Interrupt Enable bit.
const DOMAINCFG_IE: u32 = 1 << 8;

/// `domaincfg` Delivery Mode bit: 1 selects MSI delivery.
const DOMAINCFG_DM: u32 = 1 << 2;

/// Writing a source number here clears its enable bit.
pub(super) const APLIC_CLRIENUM: u64 = 0x1FDC;

/// Offset of source `source`'s `sourcecfg` register (sources from 1).
pub(super) const fn sourcecfg_offset(source: u32) -> u64
{
    source as u64 * 4
}

/// Fewest interrupt identities an IMSIC interrupt file implements (AIA
/// specification: identities `1..=ids`, `ids` from 63 to 2047).
pub(super) const IMSIC_MIN_IDS: u32 = 63;

/// Most interrupt identities an IMSIC interrupt file implements.
pub(super) const IMSIC_MAX_IDS: u32 = 2047;

/// The identity every hart's supervisor-level file takes its IPIs on: the
/// lowest, which the file ranks above every other, so a claim returns a pending
/// IPI ahead of any device's identity. No source is ever given it.
pub(super) const IPI_EID: u32 = 1;

/// The lowest identity a routed source or a message-signaled target can take:
/// 0 is no identity, and [`IPI_EID`] is the IPIs'.
pub(super) const FIRST_DEVICE_EID: u32 = 2;
const _: () =
    assert!(IPI_EID != 0 && IPI_EID < FIRST_DEVICE_EID && FIRST_DEVICE_EID < IMSIC_MIN_IDS);

/// Largest hart index an APLIC `target` register holds in MSI delivery mode:
/// its Hart Index field is bits 31:18, 14 bits wide.
pub(super) const APLIC_MAX_HART_INDEX: u32 = (1 << 14) - 1;

/// A supervisor-level APLIC domain the kernel admitted: its register window's
/// physical base, and the interrupt ids `gsi_base + 1..=gsi_base + sources`
/// its sources `1..=sources` are (`abi/boot-protocol/README.md` § riscv64
/// Interrupt Ids). A domain the boot probe refused keeps its place with
/// `sources` 0, so it implements no id.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Domain
{
    /// Physical base of the domain's register window.
    pub base: u64,
    /// The id below the domain's source 1.
    pub gsi_base: u32,
    /// Number of sources the domain implements, 0 once refused.
    pub sources: u32,
}

impl Domain
{
    /// The domain's first and last interrupt id, as `u64` so neither wraps.
    const fn ids(self) -> (u64, u64)
    {
        // u32 values widened to u64 do not wrap, and `first` is at least 1.
        let first = (self.gsi_base as u64).wrapping_add(1);
        (
            first,
            first.wrapping_add(self.sources as u64).wrapping_sub(1),
        )
    }
}

/// The check a reported APLIC domain fails, so the kernel refuses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DomainCheck
{
    /// A zero base, or a window smaller than [`APLIC_MIN_WINDOW`].
    Window,
    /// A source count outside `1..=APLIC_MAX_SOURCES`.
    Sources,
    /// An id at or past the interrupt id space's width.
    IdSpace,
    /// An id an admitted domain implements too.
    Overlap,
    /// The domain does not read back MSI delivery mode.
    MsiMode,
    /// The boot probe saw no forward from the domain.
    Probe,
}

impl DomainCheck
{
    /// Whether the kernel disables a domain this check refuses ([`disable`]), at the
    /// refusal and at each wake from a sleep: every one whose window passed, which the
    /// firmware may leave forwarding into identities the kernel hands out, at the boot
    /// or before it resumes the hart. One whose window did not (`Window`) has no
    /// registers the kernel can reach.
    pub(super) const fn disables(self) -> bool
    {
        !matches!(self, Self::Window)
    }

    /// The check's name, as a refusal's log line gives it.
    pub(super) const fn name(self) -> &'static str
    {
        match self
        {
            Self::Window => "window",
            Self::Sources => "sources",
            Self::IdSpace => "id-space",
            Self::Overlap => "overlap",
            Self::MsiMode => "msi-mode",
            Self::Probe => "probe",
        }
    }
}

/// The domain the bootloader reports as `reported`, admitted when its window
/// has a non-zero base and at least [`APLIC_MIN_WINDOW`] bytes, its source count
/// lies in `1..=APLIC_MAX_SOURCES`, its last id is below `id_count`, and none
/// of its ids is one of `admitted`'s.
///
/// # Errors
/// The first check, in that order, the domain fails.
pub(super) fn admit_domain(
    reported: &boot_protocol::AplicDomain,
    admitted: impl IntoIterator<Item = Domain>,
    id_count: u32,
) -> Result<Domain, DomainCheck>
{
    if reported.base == 0 || reported.size < APLIC_MIN_WINDOW
    {
        return Err(DomainCheck::Window);
    }
    if !(1..=APLIC_MAX_SOURCES).contains(&reported.sources)
    {
        return Err(DomainCheck::Sources);
    }
    let domain = Domain {
        base: reported.base,
        gsi_base: reported.gsi_base,
        sources: reported.sources,
    };
    let (first, last) = domain.ids();
    if last >= u64::from(id_count)
    {
        return Err(DomainCheck::IdSpace);
    }
    let overlaps = |other: Domain| {
        let (other_first, other_last) = other.ids();
        other.sources != 0 && first <= other_last && other_first <= last
    };
    if admitted.into_iter().any(overlaps)
    {
        return Err(DomainCheck::Overlap);
    }
    Ok(domain)
}

/// The domains refused and disabled at the boot ([`DomainCheck::disables`]), by their
/// windows' physical bases, which a wake from a sleep disables again ([`bring_back`]).
pub(super) struct RefusedDomains
{
    /// The bases, in the order of the refusals; 0, which no window that passed its check
    /// has, past the last.
    bases: [AtomicU64; MAX_APLICS],
}

impl RefusedDomains
{
    pub(super) const fn new() -> Self
    {
        Self {
            bases: [const { AtomicU64::new(0) }; MAX_APLICS],
        }
    }

    /// Keep the domain whose window is at `base`, which is not 0. At most `MAX_APLICS`
    /// domains are reported and each is refused at most once, so there is room. Called
    /// by the boot CPU alone, before any other runs.
    pub(super) fn keep(&self, base: u64)
    {
        if let Some(free) = self
            .bases
            .iter()
            .find(|kept| kept.load(Ordering::Relaxed) == 0)
        {
            free.store(base, Ordering::Relaxed);
        }
    }

    /// The bases of the domains kept.
    pub(super) fn bases(&self) -> impl Iterator<Item = u64> + '_
    {
        self.bases
            .iter()
            .map(|kept| kept.load(Ordering::Relaxed))
            .take_while(|&base| base != 0)
    }
}

/// The access to the registers of one APLIC domain.
pub(super) trait DomainRegisters
{
    /// Read the register at `offset`.
    ///
    /// # Safety
    /// `offset` names a register of the domain.
    unsafe fn read(&self, offset: u64) -> u32;

    /// Write `value` to the register at `offset`.
    ///
    /// # Safety
    /// As for [`read`](Self::read).
    unsafe fn write(&self, offset: u64, value: u32);
}

/// Put a domain of `sources` sources in MSI delivery mode with every source
/// disabled and inactive, then enable it; false, with the domain left
/// disabled, when it does not read back MSI delivery mode.
///
/// # Safety
/// `registers` is a domain with at least `sources` sources, and interrupts are
/// disabled.
pub(super) unsafe fn bring_up(registers: &impl DomainRegisters, sources: u32) -> bool
{
    // SAFETY: every domain has a `domaincfg`.
    unsafe { registers.write(APLIC_DOMAINCFG, DOMAINCFG_DM) };
    for source in 1..=sources
    {
        // SAFETY: every domain has a `clrienum`.
        unsafe { registers.write(APLIC_CLRIENUM, source) };
        // SAFETY: `source` is one of the domain's (contract).
        unsafe { registers.write(sourcecfg_offset(source), 0) };
    }
    // SAFETY: as for the first `domaincfg` write.
    unsafe { registers.write(APLIC_DOMAINCFG, DOMAINCFG_IE | DOMAINCFG_DM) };
    // SAFETY: as for the writes.
    if unsafe { registers.read(APLIC_DOMAINCFG) } & DOMAINCFG_DM == 0
    {
        // SAFETY: as for the writes.
        unsafe { disable(registers) };
        return false;
    }
    true
}

/// Disable a domain, whatever state it is in: it then forwards nothing.
///
/// # Safety
/// `registers` is a domain's.
pub(super) unsafe fn disable(registers: &impl DomainRegisters)
{
    // SAFETY: every domain has a `domaincfg`.
    unsafe { registers.write(APLIC_DOMAINCFG, 0) };
}

/// Give every domain the state it had after the boot, on the wake from a sleep that may
/// have lost it or left anything in its registers: each of `refused`, by base,
/// disabled, then each of `admitted` brought up ([`bring_up`]), but for one the boot
/// probe refused, whose `sources` are 0 and which `refused` names. `registers` gives
/// the registers of the domain at a base.
///
/// # Errors
/// The first admitted domain that does not take MSI delivery mode.
///
/// # Safety
/// `registers` gives a domain's for every base passed, one with the sources its
/// `Domain` states, and interrupts are disabled.
pub(super) unsafe fn bring_back<R: DomainRegisters>(
    refused: impl IntoIterator<Item = u64>,
    admitted: impl IntoIterator<Item = Domain>,
    registers: impl Fn(u64) -> R,
) -> Result<(), Domain>
{
    for base in refused
    {
        // SAFETY: a domain's registers (contract).
        unsafe { disable(&registers(base)) };
    }
    for domain in admitted
    {
        // SAFETY: a domain's registers, with its sources; interrupts are disabled
        // (contract).
        if domain.sources != 0 && !unsafe { bring_up(&registers(domain.base), domain.sources) }
        {
            return Err(domain);
        }
    }
    Ok(())
}

/// The number of the `count` domains `domain(0..count)`, sorted by `gsi_base`,
/// whose `gsi_base` is below `id`: the index a domain of `gsi_base` `id` is
/// inserted at, and one past the domain that can implement id `id`.
pub(super) fn domains_below(count: usize, domain: impl Fn(usize) -> Domain, id: u32) -> usize
{
    let (mut low, mut high) = (0, count);
    while low < high
    {
        let mid = low.midpoint(high);
        if domain(mid).gsi_base < id
        {
            // `mid` is below `high`, so this does not wrap.
            low = mid.wrapping_add(1);
        }
        else
        {
            high = mid;
        }
    }
    low
}

/// The domain index and source of interrupt id `id` among the `count` domains
/// `domain(0..count)`, sorted by `gsi_base` and with disjoint ids (as
/// [`admit_domain`] admits them): the last domain whose `gsi_base` is below
/// `id`, and source `id - gsi_base` when that is one of its sources. `None`
/// for an id no domain implements. A binary search, so no more than
/// `log2(MAX_APLICS) + 1` domains are read.
pub(super) fn locate(
    count: usize,
    domain: impl Fn(usize) -> Domain,
    id: u32,
) -> Option<(usize, u32)>
{
    let index = domains_below(count, &domain, id).checked_sub(1)?;
    let found = domain(index);
    // `found.gsi_base` is below `id`, so the difference is a source from 1.
    let source = id.wrapping_sub(found.gsi_base);
    (source <= found.sources).then_some((index, source))
}

/// One past the highest interrupt id the domains `domain(0..count)`, sorted by
/// `gsi_base` with disjoint ids, implement: the last one's last id plus one, or
/// 1 with none (id 0 is never a line). At most the `id_count` [`admit_domain`]
/// checked them against.
pub(super) fn id_limit(count: usize, domain: impl Fn(usize) -> Domain) -> u32
{
    let Some(last) = count.checked_sub(1).map(domain)
    else
    {
        return 1;
    };
    // Admitted below the id space's width, a u32.
    last.gsi_base.saturating_add(last.sources).saturating_add(1)
}

/// Whether an IMSIC file of `ids` interrupt identities lies in the range the
/// AIA specification admits.
pub(super) const fn imsic_ids_valid(ids: u32) -> bool
{
    ids >= IMSIC_MIN_IDS && ids <= IMSIC_MAX_IDS
}

/// APLIC `sourcecfg` source mode for a `SYS_IRQ_REGISTER` trigger and polarity
/// word (`IRQ_MODE_LEVEL`, `IRQ_MODE_ACTIVE_LOW` in `abi/syscall`; a word with
/// other bits is refused before this is reached): Edge1 (4) for a rising edge,
/// Edge0 (5) for a falling edge, Level1 (6) for active-high, Level0 (7) for
/// active-low.
pub(super) fn aplic_source_mode(mode: u32) -> u32
{
    let level = u64::from(mode) & syscall::IRQ_MODE_LEVEL != 0;
    let low = u64::from(mode) & syscall::IRQ_MODE_ACTIVE_LOW != 0;
    match (level, low)
    {
        (false, false) => 4,
        (false, true) => 5,
        (true, false) => 6,
        (true, true) => 7,
    }
}

/// Whether an APLIC source mode is level-sensitive (Level1 or Level0).
pub(super) const fn aplic_mode_is_level(source_mode: u32) -> bool
{
    source_mode == 6 || source_mode == 7
}

/// The APLIC `target` register value, in MSI delivery mode, that forwards a
/// source as identity `eid` to the supervisor-level file at hart index
/// `hart_index`, guest index 0: `hart_index << 18 | eid`. `None` when the hart
/// index exceeds [`APLIC_MAX_HART_INDEX`], or `eid` is 0 or past
/// [`IMSIC_MAX_IDS`] (the 11-bit EIID field).
pub(super) const fn aplic_msi_target(hart_index: u32, eid: u32) -> Option<u32>
{
    if hart_index > APLIC_MAX_HART_INDEX || eid == 0 || eid > IMSIC_MAX_IDS
    {
        return None;
    }
    Some((hart_index << 18) | eid)
}

/// Number of 64-bit `eip`/`eie` registers covering identities `0..=ids` of an
/// IMSIC file: each holds 64 identities.
pub(super) const fn imsic_reg_words(ids: u32) -> u32
{
    // `ids` is at most IMSIC_MAX_IDS, so the count does not saturate.
    ids.saturating_add(1).div_ceil(64)
}

/// The lowest free identity a source can take in an EID row (`row[eid]` is free
/// when identity `eid` is), from [`FIRST_DEVICE_EID`]: the entries below it,
/// identity 0 and the IPIs', are never taken. `None` when every identity from
/// there is taken.
pub(super) fn lowest_free_eid(row: &[crate::irq::SlotEntry]) -> Option<u32>
{
    let (index, _) = row
        .iter()
        .enumerate()
        .skip(FIRST_DEVICE_EID as usize)
        .find(|(_, entry)| entry.is_free())?;
    u32::try_from(index).ok()
}

/// The message that raises an IPI at the hart whose hart id is `hart`: the
/// physical address of its supervisor-level file, whose first register is
/// `seteipnum_le`, and the identity written there. `None` when `imsic` places
/// no file for the hart.
pub(super) fn ipi_message(imsic: &boot_protocol::ImsicLayout, hart: u32) -> Option<(u64, u32)>
{
    Some((imsic.s_file_address(u64::from(hart))?, IPI_EID))
}

/// What a claim through `stopei` returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Claimed
{
    /// No enabled identity was pending.
    Nothing,
    /// The IPIs' identity, [`IPI_EID`].
    Ipi,
    /// A source's identity.
    Device(u32),
}

/// The claim a `stopei` value reports: the identity is its bits 26:16, 0 with
/// nothing pending.
pub(super) const fn claimed(stopei: u64) -> Claimed
{
    match ((stopei >> 16) & 0x7FF) as u32
    {
        0 => Claimed::Nothing,
        IPI_EID => Claimed::Ipi,
        eid => Claimed::Device(eid),
    }
}

/// A routed APLIC source: the logical CPU whose IMSIC file it is delivered to,
/// the identity it takes there, and whether it is level-sensitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SourceRoute
{
    /// Logical index of the target CPU.
    pub cpu: u32,
    /// The identity the source takes in the target CPU's file.
    pub eid: u32,
    /// Whether the source is level-sensitive, so its unmask re-pends it.
    pub level: bool,
}

/// Bit marking a packed [`SourceRoute`] as routed, so a zero word is unrouted.
const SOURCE_ROUTED: u64 = 1 << 63;

/// Bit holding a packed [`SourceRoute`]'s `level`.
const SOURCE_LEVEL: u64 = 1 << 62;

impl SourceRoute
{
    /// The route packed into one word: the identity in bits 0..=31, the CPU
    /// in bits 32..=61, `level` and the routed mark above them. A CPU index
    /// is below `MAX_CPUS`, which 30 bits hold.
    pub(super) const fn pack(self) -> u64
    {
        let level = if self.level { SOURCE_LEVEL } else { 0 };
        SOURCE_ROUTED | level | ((self.cpu as u64) << 32) | self.eid as u64
    }

    /// The route a word [`Self::pack`] wrote, or `None` for an unrouted (zero)
    /// word.
    pub(super) const fn unpack(word: u64) -> Option<Self>
    {
        if word & SOURCE_ROUTED == 0
        {
            return None;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "each field is a u32 `pack` placed in its own bit range"
        )]
        Some(Self {
            cpu: ((word >> 32) & 0x3FFF_FFFF) as u32,
            eid: word as u32,
            level: word & SOURCE_LEVEL != 0,
        })
    }
}

#[cfg(test)]
mod tests
{
    use core::cell::{Cell, RefCell};

    use super::*;

    // Defect caught: a trigger or polarity bit read wrongly, so a level line
    // is programmed as an edge (never re-pended at unmask) or a polarity
    // inverted (a line that interrupts forever, or never).
    #[test]
    fn source_mode_follows_trigger_and_polarity()
    {
        let level = u32::try_from(syscall::IRQ_MODE_LEVEL).unwrap();
        let low = u32::try_from(syscall::IRQ_MODE_ACTIVE_LOW).unwrap();
        assert_eq!(aplic_source_mode(0), 4);
        assert_eq!(aplic_source_mode(low), 5);
        assert_eq!(aplic_source_mode(level), 6);
        assert_eq!(aplic_source_mode(level | low), 7);
        assert!(!aplic_mode_is_level(aplic_source_mode(low)));
        assert!(aplic_mode_is_level(aplic_source_mode(level | low)));
    }

    // Defect caught: a hart index or identity past the target register's
    // fields written into it, which would deliver to another hart or identity.
    #[test]
    fn msi_target_refuses_what_its_fields_cannot_hold()
    {
        assert_eq!(aplic_msi_target(3, 5), Some((3 << 18) | 5));
        assert_eq!(
            aplic_msi_target(APLIC_MAX_HART_INDEX, IMSIC_MAX_IDS),
            Some((APLIC_MAX_HART_INDEX << 18) | IMSIC_MAX_IDS)
        );
        assert_eq!(aplic_msi_target(APLIC_MAX_HART_INDEX + 1, 1), None);
        assert_eq!(aplic_msi_target(0, 0), None);
        assert_eq!(aplic_msi_target(0, IMSIC_MAX_IDS + 1), None);
    }

    fn reported(base: u64, size: u64, sources: u32, gsi_base: u32) -> boot_protocol::AplicDomain
    {
        boot_protocol::AplicDomain {
            base,
            size,
            sources,
            gsi_base,
        }
    }

    fn domain(base: u64, gsi_base: u32, sources: u32) -> Domain
    {
        Domain {
            base,
            gsi_base,
            sources,
        }
    }

    // Defect caught: a domain refused after its window check was left as the
    // firmware left it, or, by the probe, as the bring-up did, enabled and able to
    // forward into identities the kernel hands out to other lines.
    #[test]
    fn a_domain_refused_past_its_window_is_disabled()
    {
        let disabled = [
            DomainCheck::Window,
            DomainCheck::Sources,
            DomainCheck::IdSpace,
            DomainCheck::Overlap,
            DomainCheck::MsiMode,
            DomainCheck::Probe,
        ]
        .map(DomainCheck::disables);
        assert_eq!(disabled, [false, true, true, true, true, true]);
    }

    /// A domain of `SOURCES` sources as a sleep can leave it: every source active and
    /// enabled, the domain enabled.
    struct Registers
    {
        /// `domaincfg`, and the bits of it a write sets.
        config: Cell<u32>,
        writable: u32,
        /// `sourcecfg` and the enable bit of each source, from source 1.
        sources: RefCell<[(u32, bool); SOURCES as usize]>,
    }

    const SOURCES: u32 = 7;

    impl Registers
    {
        fn left_over(writable: u32) -> Self
        {
            Self {
                config: Cell::new(DOMAINCFG_IE),
                writable,
                sources: RefCell::new([(6, true); SOURCES as usize]),
            }
        }
    }

    impl DomainRegisters for &Registers
    {
        unsafe fn read(&self, offset: u64) -> u32
        {
            assert_eq!(offset, APLIC_DOMAINCFG);
            self.config.get()
        }

        unsafe fn write(&self, offset: u64, value: u32)
        {
            let mut sources = self.sources.borrow_mut();
            match offset
            {
                APLIC_DOMAINCFG => self.config.set(value & self.writable),
                APLIC_CLRIENUM => sources[value as usize - 1].1 = false,
                _ => sources[usize::try_from(offset / 4).unwrap() - 1].0 = value,
            }
            // A source active and enabled in an enabled domain of MSI delivery forwards
            // to whatever its `target` was left at.
            let forwards = self.config.get() == DOMAINCFG_IE | DOMAINCFG_DM
                && sources.iter().any(|&(mode, enabled)| mode != 0 && enabled);
            assert!(
                !forwards,
                "a source forwards after the write at {offset:#x}"
            );
        }
    }

    // Defect caught: a domain refused at the boot, by the admission or by the probe, left
    // enabled at a wake, or enabled again, with the sources the sleep left in it, which
    // then forward into identities the kernel gave to other lines.
    #[test]
    fn a_wake_disables_the_refused_domains_and_brings_the_others_up_quiet()
    {
        let msi = DOMAINCFG_IE | DOMAINCFG_DM;
        // At bases 1 to 3: one the admission refused, one the probe refused, whose
        // Delivery Mode bit reads 0, and a usable one.
        let domains = [msi, DOMAINCFG_IE, msi].map(Registers::left_over);
        let at = |base: u64| &domains[usize::try_from(base).unwrap() - 1];
        let refused = RefusedDomains::new();
        assert_eq!(refused.bases().count(), 0);
        refused.keep(1);
        refused.keep(2);
        let admitted = [domain(2, 0, 0), domain(3, 96, SOURCES)];

        // SAFETY: fakes, each of SOURCES sources.
        assert_eq!(unsafe { bring_back(refused.bases(), admitted, at) }, Ok(()));
        assert_eq!(domains.each_ref().map(|d| d.config.get()), [0, 0, msi]);
        assert_eq!(*at(3).sources.borrow(), [(0, false); SOURCES as usize]);
    }

    // Defect caught: a wake that goes on with a usable domain that forwards nothing,
    // whose lines are then lost.
    #[test]
    fn a_wake_names_the_usable_domain_that_lost_msi_delivery()
    {
        let lost = Registers::left_over(DOMAINCFG_IE);
        let usable = domain(1, 0, SOURCES);
        // SAFETY: a fake of SOURCES sources.
        let result = unsafe { bring_back([], [usable], |_| &lost) };
        assert_eq!(result, Err(usable));
        assert_eq!(lost.config.get(), 0);
    }

    // Defect caught: a refused domain dropped for want of room when every reported
    // domain is refused, which a wake then leaves enabled.
    #[test]
    fn every_reported_domain_can_be_kept_as_refused()
    {
        let refused = RefusedDomains::new();
        let bases = 1..=MAX_APLICS as u64;
        bases.clone().for_each(|base| refused.keep(base));
        assert!(refused.bases().eq(bases));
    }

    // Defect caught: an APLIC domain admitted with a source count outside the
    // specification, a window too small for its registers, or ids past the
    // interrupt id space or shared with another domain, so a route writes
    // past the domain's registers, the routing table is indexed past its end,
    // or one id names two lines.
    #[test]
    fn admit_domain_refuses_each_check()
    {
        let id_count = 32768;
        let socket0 = domain(0xd00_0000, 0, 96);
        assert_eq!(
            admit_domain(&reported(0xd00_8000, 0x8000, 96, 96), [socket0], id_count),
            Ok(domain(0xd00_8000, 96, 96))
        );
        assert_eq!(
            admit_domain(&reported(0, 0x8000, 96, 96), [], id_count),
            Err(DomainCheck::Window)
        );
        assert_eq!(
            admit_domain(
                &reported(0xd00_8000, APLIC_MIN_WINDOW - 4, 96, 96),
                [],
                id_count
            ),
            Err(DomainCheck::Window)
        );
        for sources in [0, APLIC_MAX_SOURCES + 1]
        {
            assert_eq!(
                admit_domain(&reported(0xd00_8000, 0x8000, sources, 96), [], id_count),
                Err(DomainCheck::Sources)
            );
        }
        assert_eq!(
            admit_domain(
                &reported(0xd00_8000, 0x4000, APLIC_MAX_SOURCES, 0),
                [],
                id_count
            ),
            Ok(domain(0xd00_8000, 0, APLIC_MAX_SOURCES))
        );
        // The last id is gsi_base + sources: 32767 fits, 32768 does not, and a
        // GSI base near u32::MAX does not wrap into the space.
        assert_eq!(
            admit_domain(&reported(0x1000, 0x4000, 7, id_count - 8), [], id_count),
            Ok(domain(0x1000, id_count - 8, 7))
        );
        for gsi_base in [id_count - 7, u32::MAX - 1]
        {
            assert_eq!(
                admit_domain(&reported(0x1000, 0x4000, 7, gsi_base), [], id_count),
                Err(DomainCheck::IdSpace)
            );
        }
        // Ids 96 and 97 are the boundary: 96 is socket 0's last.
        assert_eq!(
            admit_domain(&reported(0xd00_8000, 0x8000, 96, 95), [socket0], id_count),
            Err(DomainCheck::Overlap)
        );
        assert_eq!(
            admit_domain(&reported(0xd00_8000, 0x8000, 10, 0), [socket0], id_count),
            Err(DomainCheck::Overlap)
        );
        // A refused domain (sources 0) implements no id.
        assert_eq!(
            admit_domain(
                &reported(0xd00_8000, 0x8000, 96, 0),
                [domain(1, 0, 0)],
                id_count
            ),
            Ok(domain(0xd00_8000, 0, 96))
        );
    }

    // Defect caught: an id located in the domain below or above its own, a
    // domain's GSI base taken as one of its sources (source 0 is reserved),
    // its last source missed, an id in the gap between domains or past them
    // located, or a refused domain's id located.
    #[test]
    fn locate_finds_each_id_in_its_own_domain()
    {
        let domains = [
            domain(0xd00_0000, 0, 96),
            domain(0xd00_8000, 96, 96),
            domain(0xe00_0000, 300, 4),
            domain(0xe00_8000, 400, 0),
        ];
        let at = |i: usize| domains[i];
        let n = domains.len();
        assert_eq!(locate(n, at, 0), None);
        assert_eq!(locate(n, at, 1), Some((0, 1)));
        assert_eq!(locate(n, at, 96), Some((0, 96)));
        assert_eq!(locate(n, at, 97), Some((1, 1)));
        assert_eq!(locate(n, at, 192), Some((1, 96)));
        assert_eq!(locate(n, at, 193), None);
        assert_eq!(locate(n, at, 300), None);
        assert_eq!(locate(n, at, 301), Some((2, 1)));
        assert_eq!(locate(n, at, 304), Some((2, 4)));
        assert_eq!(locate(n, at, 305), None);
        assert_eq!(locate(n, at, 401), None);
        assert_eq!(locate(n, at, u32::MAX), None);
        assert_eq!(locate(0, at, 1), None);
        assert_eq!(domains_below(n, at, 96), 1);
        assert_eq!(domains_below(n, at, 97), 2);
        assert_eq!(domains_below(n, at, 0), 0);
        assert_eq!(id_limit(3, at), 305);
        assert_eq!(id_limit(1, at), 97);
        assert_eq!(id_limit(0, at), 1);
    }

    // Defect caught: an IMSIC identity count outside the specification
    // accepted, which would size the EID rows past the registers the file
    // implements.
    #[test]
    fn imsic_counts_outside_the_specification_are_refused()
    {
        assert!(imsic_ids_valid(63) && imsic_ids_valid(255) && imsic_ids_valid(2047));
        assert!(!imsic_ids_valid(62) && !imsic_ids_valid(2048) && !imsic_ids_valid(0));
    }

    // Defect caught: a register count that misses the file's last identities
    // (left disabled or pending) or writes past its last register.
    #[test]
    fn imsic_registers_cover_every_identity()
    {
        assert_eq!(imsic_reg_words(63), 1);
        assert_eq!(imsic_reg_words(255), 4);
        assert_eq!(imsic_reg_words(2047), 32);
    }

    // Defect caught: identity 0 handed out (the IMSIC reserves it, so the
    // source would never be claimed) or the IPIs' identity (the source's
    // interrupts would be taken as IPIs and never delivered), a taken identity
    // handed out twice, or a full row not reported.
    #[test]
    fn lowest_free_eid_skips_the_reserved_identities_and_taken_ones()
    {
        use crate::irq::{Slot, SlotEntry};
        let row: [SlotEntry; 5] = [const { SlotEntry::free() }; 5];
        assert_eq!(lowest_free_eid(&row), Some(2));
        row[2].store(Slot::Line(10));
        row[4].store(Slot::Unbound);
        assert_eq!(lowest_free_eid(&row), Some(3));
        row[3].store(Slot::Line(0));
        assert_eq!(lowest_free_eid(&row), None);
        row[4].store(Slot::Free);
        assert_eq!(lowest_free_eid(&row), Some(4));
    }

    // Defect caught: an IPI written to another hart's file, or as an identity
    // a source can hold, or one sent for a hart the layout places no file for.
    #[test]
    fn an_ipi_is_the_reserved_identity_written_to_its_harts_own_file()
    {
        let imsic = boot_protocol::ImsicLayout {
            base: 0x2800_0000,
            ids: 255,
            guest_index_bits: 1,
            hart_index_bits: 2,
            group_index_bits: 1,
            group_index_shift: 24,
        };
        assert_eq!(ipi_message(&imsic, 0), Some((0x2800_0000, 1)));
        assert_eq!(ipi_message(&imsic, 3), Some((0x2800_6000, 1)));
        assert_eq!(ipi_message(&imsic, 5), Some((0x2900_2000, 1)));
        assert_eq!(ipi_message(&imsic, 8), None);
        assert_eq!(ipi_message(&boot_protocol::ImsicLayout::zero(), 0), None);
    }

    // Defect caught: a claimed IPI looked up as a device's identity (the
    // shootdown or wake it announces is lost), or a device's taken as an IPI.
    #[test]
    fn a_claim_tells_the_ipi_from_a_device()
    {
        let stopei = |eid: u64| (eid << 16) | eid;
        assert_eq!(claimed(0), Claimed::Nothing);
        assert_eq!(claimed(stopei(1)), Claimed::Ipi);
        assert_eq!(claimed(stopei(2)), Claimed::Device(2));
        assert_eq!(claimed(stopei(2047)), Claimed::Device(IMSIC_MAX_IDS));
    }

    // Defect caught: a field lost or bled into another in the packed word, so
    // an unroute frees the wrong identity or CPU, or an unmask misses the
    // level re-pend; or a zero word read as routed.
    #[test]
    fn source_route_round_trips_and_zero_is_unrouted()
    {
        let route = SourceRoute {
            cpu: 8191,
            eid: IMSIC_MAX_IDS,
            level: true,
        };
        assert_eq!(SourceRoute::unpack(route.pack()), Some(route));
        let edge = SourceRoute {
            cpu: 0,
            eid: FIRST_DEVICE_EID,
            level: false,
        };
        assert_eq!(SourceRoute::unpack(edge.pack()), Some(edge));
        assert_eq!(SourceRoute::unpack(0), None);
    }
}
