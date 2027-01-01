// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// abi/boot-protocol/src/layout.rs

//! Shared kernel-half layout arithmetic.
//!
//! The bootloader selects the direct-map virtual base (KASLR, #252) and the
//! kernel validates the window at Phase 0 and re-checks it at Phase 3. Both sides MUST
//! agree bitwise on two derived quantities — the highest RAM address the
//! direct map covers and the full ceiling of everything Phase 3 maps at
//! `direct_map_base + phys` — so the arithmetic lives here, in the one
//! crate both link against, instead of being duplicated and drifting. The sleep
//! registers of x86-64 that lie in memory are mapped there too and are in no
//! ceiling: the bootloader leaves room for them where it can
//! ([`draw_direct_map_base`]), and the kernel drops the sleep record of a boot
//! whose direct map does not reach them.

use crate::{AplicDomains, FramebufferInfo, ImsicLayout, KernelMmio, MemoryMapEntry, MemoryType};

/// Direct-map large-page size: the direct map is built from 2 MiB leaves,
/// so every ceiling here is rounded to this granule.
pub const DIRECT_MAP_ALIGN: u64 = 2 * 1024 * 1024;

/// The kernel's link-time virtual base (`KERNEL_VBASE` in both linker
/// scripts): the zero-slide image base and the floor of the top-2 GiB
/// image window. `BootInfo.kernel_virtual_base - KERNEL_LINK_BASE` is the
/// KASLR slide.
pub const KERNEL_LINK_BASE: u64 = 0xFFFF_FFFF_8000_0000;

/// Required alignment of the KASLR image slide.
pub const IMAGE_SLIDE_ALIGN: u64 = DIRECT_MAP_ALIGN;

/// Size of the kernel image window: the top 2 GiB of the virtual address
/// space, `[KERNEL_LINK_BASE, 2^64)`. Both `code-model=small`+PIC (x86-64)
/// and `medany` (riscv64) reach any target within it from any point in it,
/// so the whole image can slide freely inside the window.
pub const IMAGE_WINDOW_SIZE: u64 = 2 * 1024 * 1024 * 1024;

/// Guard left at the top of the image window so a slid image never abuts
/// the `2^64` wrap.
pub const IMAGE_WINDOW_GUARD: u64 = DIRECT_MAP_ALIGN;

/// Alignment of the randomized direct-map base: 1 GiB preserves 2 MiB
/// VA≡PA congruence for the large-page direct map, keeps PD/PDPT boundary
/// geometry identical to the zero-based layout, and is the natural granule
/// for a future 1 GiB gigapage direct map.
pub const DIRECT_MAP_BASE_ALIGN: u64 = 1024 * 1024 * 1024;

/// Guard left between the top of the direct map and the kernel image base.
pub const DIRECT_MAP_GUARD: u64 = DIRECT_MAP_BASE_ALIGN;

/// Stack the bootloader guarantees the kernel at entry: at least this many
/// bytes available below the entry stack pointer (core/boot/docs/kernel-handoff.md).
/// The kernel's boot phases run on it until `kernel_entry` rebases it into the
/// direct map, and the kernel's Phase 3 identity window over the stack is
/// derived from it. The reference bootloader allocates exactly this many bytes
/// of stack, above one guard page its page tables leave unmapped
/// (core/boot/docs/boot-flow.md § Step 6), and which the kernel's direct map
/// leaves unmapped too when the stack's base mark confirms that layout.
///
/// Measured bound (the kernel's paint report, ktest `stress::stack_depth`): debug
/// builds peak at 15304 B of it on `x86_64` at 4, 16 and 128 CPUs, and on
/// `riscv64` at 14160 B at 4, 14176 B at 16 and 13856 B at 128; release builds,
/// measured at 4 CPUs, at 14856 B (`x86_64`) and 13672 B (`riscv64`). The deepest
/// leaves a margin of about 76%. The report gives the depth, not the path that
/// reached it.
pub const HANDOFF_STACK_BYTES: usize = 64 * 1024;

/// Word every idle, thread, and handoff stack is filled with when it is allocated, so the
/// deepest use of a stack is measured from the lowest word that no longer holds it. The
/// bootloader paints the handoff stack with it, and the kernel paints its
/// idle and thread stacks (core/kernel/docs/memory-internals.md § Kernel
/// Stack Depth). A diagnostic convention, not a layout field.
pub const STACK_PAINT: u64 = 0x5EAF_57AC_5EAF_57AC;

/// Word the bootloader writes at the lowest address of the handoff stack,
/// below the painted words, so the kernel can confirm where the stack it
/// derived from its entry stack pointer begins. An overflow of the stack
/// overwrites it.
pub const HANDOFF_STACK_BASE_MARK: u64 = 0xBA5E_0F57_ACC0_FFEE;

// The paint must differ from zero (a zero-filled stack would read untouched)
// and from the mark (the mark would read as paint).
const _: () = assert!(STACK_PAINT != 0 && STACK_PAINT != HANDOFF_STACK_BASE_MARK);

/// Choose a 2 MiB-aligned KASLR image slide from a raw entropy word.
///
/// The image occupies `[KERNEL_LINK_BASE + slide, + slide + span]` inside
/// the top-2 GiB window, leaving [`IMAGE_WINDOW_GUARD`] at the top. Returns
/// 0 when the image plus guard would not fit (never for a real kernel).
#[must_use]
pub fn image_slide(rand: u64, span_bytes: u64) -> u64
{
    let span = align_up_2m(span_bytes);
    let Some(max_slide) = span
        .checked_add(IMAGE_WINDOW_GUARD)
        .and_then(|reserved| IMAGE_WINDOW_SIZE.checked_sub(reserved))
    else
    {
        return 0;
    };
    // `max_slide` lies inside the 2 GiB window, so the slot count is at least
    // one and cannot saturate, and the slide, at most `max_slide`, cannot
    // either.
    let slots = (max_slide / IMAGE_SLIDE_ALIGN).saturating_add(1);
    rand.checked_rem(slots)
        .unwrap_or(0)
        .saturating_mul(IMAGE_SLIDE_ALIGN)
}

/// Number of 1 GiB-aligned direct-map base slots in
/// `[floor, image_base - DIRECT_MAP_GUARD - ceiling]`.
///
/// `floor` is the paging mode's kernel-half base (1 GiB-aligned); `ceiling`
/// is [`direct_map_ceiling`]; `image_base` is the (possibly slid) kernel
/// image base. Returns 0 when the window does not fit.
#[must_use]
pub fn direct_map_slots(floor: u64, image_base: u64, ceiling: u64) -> u64
{
    let Some(reserved) = ceiling.checked_add(DIRECT_MAP_GUARD)
    else
    {
        return 0;
    };
    let Some(max_base) = image_base.checked_sub(reserved)
    else
    {
        return 0;
    };
    let Some(window) = max_base.checked_sub(floor)
    else
    {
        return 0;
    };
    // The quotient is below 2^34, so adding the first slot cannot saturate.
    (window / DIRECT_MAP_BASE_ALIGN).saturating_add(1)
}

/// Choose a 1 GiB-aligned direct-map base from a raw entropy word.
///
/// Returns `(base, limited)`: `limited` is true when the window had fewer
/// than two slots, in which case `base` is `floor` (the deterministic
/// fallback, flagged [`crate::KASLR_DM_WINDOW_LIMITED`]).
#[must_use]
pub fn direct_map_base(rand: u64, floor: u64, image_base: u64, ceiling: u64) -> (u64, bool)
{
    let slots = direct_map_slots(floor, image_base, ceiling);
    if slots < 2
    {
        (floor, true)
    }
    else
    {
        // The offset is at most `max_base - floor` of `direct_map_slots`, so
        // neither operation can saturate.
        let offset = rand
            .checked_rem(slots)
            .unwrap_or(0)
            .saturating_mul(DIRECT_MAP_BASE_ALIGN);
        (floor.saturating_add(offset), false)
    }
}

/// The bootloader's draw: [`direct_map_base`], with room left for
/// `sleep_registers`, the `(base, size)` of each sleep register in memory
/// ([`crate::SleepRegisters::memory_registers`]), none of which `ceiling` counts.
///
/// The kernel maps a register only where the direct map reaches it below
/// [`KERNEL_LINK_BASE`], so with one in the record the base is drawn against that
/// and not against the slid `image_base`. When that leaves fewer than two slots, as
/// for a register far above memory, the registers are passed over: a machine
/// that cannot sleep still boots, at a random base where RAM allows one.
#[must_use]
pub fn draw_direct_map_base(
    rand: u64,
    floor: u64,
    image_base: u64,
    ceiling: u64,
    sleep_registers: impl Iterator<Item = (u64, u64)>,
) -> (u64, bool)
{
    let registers_end = sleep_registers
        .map(|(base, size)| align_up_2m(base.saturating_add(size)))
        .max();
    if let Some(end) = registers_end
    {
        let drawn = direct_map_base(rand, floor, KERNEL_LINK_BASE, ceiling.max(end));
        if !drawn.1
        {
            return drawn;
        }
    }
    direct_map_base(rand, floor, image_base, ceiling)
}

/// Round `value` up to the next [`DIRECT_MAP_ALIGN`] boundary.
///
/// Returns `u64::MAX` when that boundary is `2^64` or past it: as a ceiling
/// it still bounds `value`, and no direct-map window fits below it.
#[must_use]
pub const fn align_up_2m(value: u64) -> u64
{
    match value.checked_add(DIRECT_MAP_ALIGN - 1)
    {
        Some(bumped) => bumped & !(DIRECT_MAP_ALIGN - 1),
        None => u64::MAX,
    }
}

/// Highest physical address of any RAM region in the memory map: the
/// exclusive upper bound of `Usable`, `Loaded`, `AcpiReclaimable`, and
/// `Persistent` entries, or 0 when the map contains none.
///
/// `Reserved` entries are excluded because they may represent high-address
/// MMIO regions (`PCIe` BARs, firmware flash, LAPIC, etc.) whose physical
/// addresses can be in the hundreds-of-GiB range, which would require far
/// more page-table frames than the kernel's Phase-3 boot pool provides.
#[must_use]
pub fn max_ram_address(entries: &[MemoryMapEntry]) -> u64
{
    entries
        .iter()
        .filter(|e| {
            matches!(
                e.memory_type,
                MemoryType::Usable
                    | MemoryType::Loaded
                    | MemoryType::AcpiReclaimable
                    | MemoryType::Persistent
            )
        })
        .map(|e| e.physical_base.saturating_add(e.size))
        .max()
        .unwrap_or(0)
}

/// Exclusive upper bound of everything Phase 3 must map at
/// `direct_map_base + phys`, rounded to [`DIRECT_MAP_ALIGN`]: RAM
/// ([`max_ram_address`]), the framebuffer when it lies above RAM, and the
/// kernel-internal MMIO regions ([`mmio_direct_map_regions`]). Not the x86-64
/// sleep registers that lie in memory, which the kernel maps where they fit
/// ([`draw_direct_map_base`]).
///
/// `direct_map_base + direct_map_ceiling(..) <= kernel_virtual_base` is the
/// no-overlap invariant between the direct map and the kernel image window;
/// the bootloader enforces it when choosing a randomized base and the
/// kernel re-checks it at Phase 3.
#[must_use]
pub fn direct_map_ceiling(
    entries: &[MemoryMapEntry],
    framebuffer: &FramebufferInfo,
    kernel_mmio: &KernelMmio,
) -> u64
{
    let ram_ceiling = align_up_2m(max_ram_address(entries));
    let mut ceiling = ram_ceiling;

    if framebuffer.physical_base != 0
    {
        // Two `u32` factors cannot overflow a `u64` product.
        let fb_bytes = u64::from(framebuffer.stride).saturating_mul(u64::from(framebuffer.height));
        let fb_end = framebuffer.physical_base.saturating_add(fb_bytes);
        ceiling = ceiling.max(align_up_2m(fb_end));
    }

    for (base, size) in mmio_direct_map_regions(kernel_mmio, ram_ceiling)
    {
        ceiling = ceiling.max(align_up_2m(base.saturating_add(size)));
    }

    ceiling
}

// ── Kernel-internal MMIO regions mapped through the direct map ──────────────

/// Default xAPIC local APIC physical base. Architectural reset value defined
/// by Intel SDM Vol. 3A §10.4.1; firmware may relocate via the
/// `IA32_APIC_BASE` MSR but must report the new value through ACPI MADT.
#[cfg(target_arch = "x86_64")]
pub const DEFAULT_LAPIC_BASE: u64 = 0xFEE0_0000;

/// Default I/O APIC physical base used when the bootloader did not discover
/// any. Standard PC/AT and modern xAPIC layouts place the first I/O APIC at
/// this address.
#[cfg(target_arch = "x86_64")]
pub const DEFAULT_IOAPIC_BASE: u64 = 0xFEC0_0000;

/// Standard MMIO window size for both LAPIC and a single I/O APIC (4 KiB).
#[cfg(target_arch = "x86_64")]
pub const MMIO_REGION_SIZE: u64 = 0x1000;

/// Kernel-internal MMIO regions the kernel maps at `direct_map_base + phys`
/// during Phase 3, derived from [`KernelMmio`] with the kernel's compiled-in
/// fallbacks: the LAPIC window (discovered base or [`DEFAULT_LAPIC_BASE`])
/// and every discovered I/O APIC (or [`DEFAULT_IOAPIC_BASE`] when the MADT
/// reported none), each as `(base, size)`.
///
/// A region below `_ram_ceiling` is yielded too: the kernel maps its pages
/// uncacheable there, which splits the direct map's large page.
#[cfg(target_arch = "x86_64")]
pub fn mmio_direct_map_regions(
    km: &KernelMmio,
    _ram_ceiling: u64,
) -> impl Iterator<Item = (u64, u64)> + Clone
{
    let lapic = if km.lapic_base != 0
    {
        km.lapic_base
    }
    else
    {
        DEFAULT_LAPIC_BASE
    };
    let default_ioapic = (km.ioapic_count == 0).then_some((DEFAULT_IOAPIC_BASE, MMIO_REGION_SIZE));
    let ioapics = km
        .ioapics
        .iter()
        .take(km.ioapic_count as usize)
        .map(|entry| (entry.phys_base, MMIO_REGION_SIZE));
    core::iter::once((lapic, MMIO_REGION_SIZE))
        .chain(default_ioapic)
        .chain(ioapics)
}

/// Kernel-internal MMIO regions the kernel maps at `direct_map_base + phys`
/// during Phase 3: [`riscv_mmio_windows`] of [`KernelMmio`], the UART at
/// [`DEFAULT_UART_BASE`] when the bootloader reported none. `ram_ceiling` is
/// [`max_ram_address`] rounded up to [`DIRECT_MAP_ALIGN`].
#[cfg(target_arch = "riscv64")]
pub fn mmio_direct_map_regions(
    km: &KernelMmio,
    ram_ceiling: u64,
) -> impl Iterator<Item = (u64, u64)> + Clone
{
    let uart = uart_window(km.uart_base, km.uart_size);
    riscv_mmio_windows(uart, &km.aplics, &km.imsic, ram_ceiling)
}

// The riscv64 windows are derived on every arch, so the derivation is
// host-tested; only the `KernelMmio` that carries their fields is gated.

/// Default ns16550-compatible UART physical base on riscv64, used when the
/// bootloader discovered none: the QEMU `virt` machine's.
pub const DEFAULT_UART_BASE: u64 = 0x1000_0000;

/// Default size of the riscv64 UART's register window, used when the
/// bootloader reported none.
pub const DEFAULT_UART_SIZE: u64 = 0x1000;

/// Size of an APLIC domain's registers, the part of its window the kernel
/// accesses: the 16 KiB that hold `domaincfg`, every `sourcecfg`, the enable and
/// pending registers, and every `target` (`target[1023]` ends at 0x4000).
pub const APLIC_REGISTERS_SIZE: u64 = 0x4000;

/// The riscv64 UART's `(base, size)` for the `KernelMmio` fields `base` and
/// `size`, each replaced by its default when zero.
#[must_use]
pub const fn uart_window(base: u64, size: u64) -> (u64, u64)
{
    (
        if base == 0 { DEFAULT_UART_BASE } else { base },
        if size == 0 { DEFAULT_UART_SIZE } else { size },
    )
}

/// The MMIO windows the riscv64 kernel accesses through the direct map that lie
/// at or above `ram_ceiling`, each as `(base, size)`: the UART's `uart`, the
/// registers of each APLIC domain whose window holds them (the kernel refuses
/// any other domain unread), and one run for each group of the IMSIC layout,
/// which holds the group's interrupt files.
///
/// A window below `ram_ceiling` is left out, and one across it is cut there:
/// the direct map of RAM covers every address below, in large pages, and the
/// platform's physical memory attributes give the window its memory type.
pub fn riscv_mmio_windows(
    uart: (u64, u64),
    aplics: &AplicDomains,
    imsic: &ImsicLayout,
    ram_ceiling: u64,
) -> impl Iterator<Item = (u64, u64)> + Clone
{
    let domains = aplics
        .as_slice()
        .iter()
        .filter(|domain| domain.base != 0 && domain.size >= APLIC_REGISTERS_SIZE)
        .map(|domain| (domain.base, APLIC_REGISTERS_SIZE));
    core::iter::once(uart)
        .chain(domains)
        .chain(imsic_group_windows(*imsic))
        .filter_map(move |(base, size)| {
            let start = base.max(ram_ceiling);
            let above = base.saturating_add(size).saturating_sub(start);
            (above != 0).then_some((start, above))
        })
}

/// The run of interrupt files of each group of `imsic`, as `(base, size)`: the
/// files of every hart index, the guest files between the supervisor-level ones
/// included. None for a layout that places no file.
fn imsic_group_windows(imsic: ImsicLayout) -> impl Iterator<Item = (u64, u64)> + Clone
{
    let hart_bits = u32::from(imsic.hart_index_bits);
    let run_shift = hart_bits
        .saturating_add(u32::from(imsic.guest_index_bits))
        .saturating_add(12);
    (0u64..).map_while(move |group| {
        // The group's hart index 0. The layout places no file past its last
        // group, the 128th at most, which ends the walk.
        let first = imsic.s_file_address(group.checked_shl(hart_bits)?)?;
        Some((first, 1u64.checked_shl(run_shift)?))
    })
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    fn ram(base: u64, size: u64) -> MemoryMapEntry
    {
        MemoryMapEntry {
            physical_base: base,
            size,
            memory_type: MemoryType::Usable,
        }
    }

    #[test]
    fn max_ram_ignores_reserved()
    {
        let entries = [
            ram(0, 0x8000_0000),
            MemoryMapEntry {
                physical_base: 0x40_0000_0000,
                size: 0x1000,
                memory_type: MemoryType::Reserved,
            },
        ];
        assert_eq!(max_ram_address(&entries), 0x8000_0000);
    }

    #[test]
    fn max_ram_empty_map_is_zero()
    {
        assert_eq!(max_ram_address(&[]), 0);
    }

    #[test]
    fn ceiling_rounds_ram_to_2m()
    {
        let entries = [ram(0, 0x1F_F000)];
        let fb = FramebufferInfo::empty();
        let km = KernelMmio::zero();
        let ceiling = direct_map_ceiling(&entries, &fb, &km);
        assert!(ceiling >= align_up_2m(0x1F_F000));
        assert_eq!(ceiling % DIRECT_MAP_ALIGN, 0);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn ceiling_covers_default_apics_above_ram()
    {
        // 512 MiB of RAM: the LAPIC/IOAPIC windows near 4 GiB dominate.
        let entries = [ram(0, 0x2000_0000)];
        let fb = FramebufferInfo::empty();
        let km = KernelMmio::zero();
        let ceiling = direct_map_ceiling(&entries, &fb, &km);
        assert!(ceiling >= DEFAULT_LAPIC_BASE + MMIO_REGION_SIZE);
        assert!(ceiling >= DEFAULT_IOAPIC_BASE + MMIO_REGION_SIZE);
    }

    #[test]
    fn ceiling_covers_high_framebuffer()
    {
        let entries = [ram(0, 0x2000_0000)];
        let fb = FramebufferInfo {
            physical_base: 0x8_0000_0000,
            width: 1024,
            height: 768,
            stride: 4096,
            pixel_format: crate::PixelFormat::Rgbx8,
        };
        let km = KernelMmio::zero();
        let ceiling = direct_map_ceiling(&entries, &fb, &km);
        assert!(ceiling >= align_up_2m(0x8_0000_0000 + 4096 * 768));
    }

    /// A layout of two groups of four harts, two files a hart, its groups 1 TiB
    /// apart.
    fn two_groups(base: u64) -> ImsicLayout
    {
        ImsicLayout {
            base,
            ids: 255,
            guest_index_bits: 1,
            hart_index_bits: 2,
            group_index_bits: 1,
            group_index_shift: 40,
        }
    }

    // Defect caught: a window above RAM the kernel writes and Phase 3 does not
    // map (its first access faults), or one below RAM returned, which splits the
    // large page an IPI's store goes through.
    #[test]
    fn exactly_the_riscv_windows_above_ram_are_returned()
    {
        let mut aplics = AplicDomains::zero();
        let mut domain = |base, size| {
            aplics.push(crate::AplicDomain {
                base,
                size,
                sources: 96,
                gsi_base: 0,
            });
        };
        domain(0xD00_0000, 0x8000);
        domain(0x20_0000_0000, 0x8000);
        // Refused by the kernel before it reads a register: too small, no base.
        domain(0x30_0000_0000, APLIC_REGISTERS_SIZE - 4);
        domain(0, 0x8000);
        let imsic = two_groups(0x2800_0000);
        let ceiling = 0x1_0000_0000;
        let out: Vec<_> =
            riscv_mmio_windows((0x10_0000_0000, 0x100), &aplics, &imsic, ceiling).collect();
        assert_eq!(
            out,
            [
                (0x10_0000_0000, 0x100),
                (0x20_0000_0000, APLIC_REGISTERS_SIZE),
                (0x100_2800_0000, 0x8000),
            ]
        );
        // QEMU `virt`: every window below the end of RAM.
        let low = ImsicLayout {
            group_index_bits: 0,
            ..imsic
        };
        let mut virt = AplicDomains::zero();
        virt.push(aplics.domains[0]);
        assert_eq!(
            riscv_mmio_windows(uart_window(0, 0), &virt, &low, ceiling).count(),
            0
        );
    }

    // Defect caught: a hart's interrupt file left out of the windows, so the
    // first IPI to it faults in the sender.
    #[test]
    fn every_harts_file_above_ram_lies_in_a_window()
    {
        let imsic = two_groups(0x8_0000_0000);
        let out: Vec<_> =
            riscv_mmio_windows((0, 0), &AplicDomains::zero(), &imsic, 0x1_0000_0000).collect();
        assert_eq!(out.len(), 2);
        for hart in 0..8
        {
            let file = imsic.s_file_address(hart).unwrap();
            assert!(
                out.iter()
                    .any(|&(base, size)| base <= file && file + 0x1000 <= base + size),
                "hart {hart}"
            );
        }
        assert_eq!(imsic.s_file_address(8), None);
    }

    // Defect caught: a window across the end of RAM mapped from its base, over
    // the direct map's large page, or dropped.
    #[test]
    fn a_window_across_the_ram_ceiling_is_cut_there()
    {
        let imsic = ImsicLayout {
            group_index_bits: 0,
            ..two_groups(0x7FFF_C000)
        };
        let out: Vec<_> =
            riscv_mmio_windows((0, 0), &AplicDomains::zero(), &imsic, 0x8000_0000).collect();
        assert_eq!(out, [(0x8000_0000, 0x4000)]);
    }

    // Defect caught: a group of the widest layout left out, or a layout past the
    // specification's widths read as one of some other shape.
    #[test]
    fn every_group_of_a_valid_layout_has_a_window_and_an_invalid_layout_none()
    {
        let imsic = ImsicLayout {
            group_index_bits: 7,
            ..two_groups(0x8_0000_0000)
        };
        assert_eq!(imsic_group_windows(imsic).count(), 128);
        for hart_index_bits in [16, 64, 255]
        {
            let wide = ImsicLayout {
                hart_index_bits,
                ..imsic
            };
            assert_eq!(imsic_group_windows(wide).count(), 0);
        }
        assert_eq!(imsic_group_windows(ImsicLayout::zero()).count(), 0);
    }

    #[test]
    fn image_slide_is_2m_aligned_and_bounded()
    {
        let span = 8 * 1024 * 1024;
        for rand in [0u64, 1, 7, 1023, 0xDEAD_BEEF, u64::MAX]
        {
            let slide = image_slide(rand, span);
            assert_eq!(slide % IMAGE_SLIDE_ALIGN, 0);
            assert!(slide + align_up_2m(span) + IMAGE_WINDOW_GUARD <= IMAGE_WINDOW_SIZE);
        }
    }

    #[test]
    fn image_slide_of_oversized_span_is_zero()
    {
        for span in [IMAGE_WINDOW_SIZE, u64::MAX - DIRECT_MAP_ALIGN, u64::MAX]
        {
            assert_eq!(image_slide(0xDEAD_BEEF, span), 0);
        }
    }

    #[test]
    fn align_up_2m_saturates_past_top()
    {
        assert_eq!(align_up_2m(0), 0);
        assert_eq!(align_up_2m(1), DIRECT_MAP_ALIGN);
        assert_eq!(
            align_up_2m(u64::MAX - DIRECT_MAP_ALIGN),
            u64::MAX - DIRECT_MAP_ALIGN + 1
        );
        assert_eq!(align_up_2m(u64::MAX - DIRECT_MAP_ALIGN + 2), u64::MAX);
        assert_eq!(align_up_2m(u64::MAX), u64::MAX);
    }

    #[test]
    fn max_ram_saturates_on_wrapping_entry()
    {
        let entries = [ram(0, 0x8000_0000), ram(u64::MAX - 0xFFF, 0x2000)];
        assert_eq!(max_ram_address(&entries), u64::MAX);
    }

    #[test]
    fn ceiling_of_wrapping_ram_leaves_no_window()
    {
        let entries = [ram(u64::MAX - 0xFFF, 0x2000)];
        let fb = FramebufferInfo::empty();
        let km = KernelMmio::zero();
        let ceiling = direct_map_ceiling(&entries, &fb, &km);
        assert_eq!(ceiling, u64::MAX);
        assert_eq!(
            direct_map_slots(0xFFFF_8000_0000_0000, KERNEL_LINK_BASE, ceiling),
            0
        );
    }

    #[test]
    fn direct_map_slots_floor_above_window_is_zero()
    {
        assert_eq!(direct_map_slots(KERNEL_LINK_BASE, KERNEL_LINK_BASE, 0), 0);
    }

    #[test]
    fn image_slide_has_many_slots()
    {
        // A ~2 MiB kernel gives ~1022 slots (~10 bits). Distinct rands
        // should land on distinct slides.
        let span = 2 * 1024 * 1024;
        assert_ne!(image_slide(0, span), image_slide(1, span));
        assert_eq!(image_slide(1, span), IMAGE_SLIDE_ALIGN);
    }

    #[test]
    fn direct_map_base_is_1g_aligned_and_below_image()
    {
        // x86-64 / Sv48 floor, ~512 MiB RAM (ceiling dominated by APICs
        // near 4 GiB), image at the link base.
        let floor = 0xFFFF_8000_0000_0000;
        let image = KERNEL_LINK_BASE;
        let ceiling = 0x1_0000_0000; // 4 GiB
        for rand in [0u64, 1, 5, 12345, u64::MAX]
        {
            let (base, limited) = direct_map_base(rand, floor, image, ceiling);
            assert_eq!(base % DIRECT_MAP_BASE_ALIGN, 0);
            assert!(base >= floor);
            assert!(base + ceiling + DIRECT_MAP_GUARD <= image);
            assert!(!limited);
        }
    }

    // Defect caught: a base drawn with no room for a sleep register in memory,
    // so that whether the machine can sleep depends on the draw.
    #[test]
    fn a_drawn_base_reaches_the_sleep_registers_in_memory()
    {
        let floor = 0xFFFF_8000_0000_0000;
        let ceiling = 0x1_0000_0000;
        // The highest image, above the link base.
        let image = KERNEL_LINK_BASE + (IMAGE_WINDOW_SIZE - 2 * DIRECT_MAP_ALIGN);
        // One under the ceiling, one above it, and one that leaves two slots.
        for register in [0xFED8_0004, 0x38_0000_0000, 0x7FFE_BFFF_F000]
        {
            for rand in [0u64, 1, 12345, u64::MAX]
            {
                let registers = [(0xFED8_0000, 1), (register, 1)];
                let (base, limited) =
                    draw_direct_map_base(rand, floor, image, ceiling, registers.into_iter());
                assert!(!limited && base >= floor);
                assert_eq!(base % DIRECT_MAP_BASE_ALIGN, 0);
                assert!(base + ceiling + DIRECT_MAP_GUARD <= image);
                assert!(base + register + 0x1000 <= KERNEL_LINK_BASE);
            }
        }
    }

    // Defect caught: a register the direct map cannot hold that takes the
    // randomization, or the window, from the rest of the direct map.
    #[test]
    fn a_register_past_every_direct_map_leaves_the_draw_as_it_is()
    {
        let floor = 0xFFFF_8000_0000_0000;
        let ceiling = 0x1_0000_0000;
        let plain = direct_map_base(12345, floor, KERNEL_LINK_BASE, ceiling);
        assert!(!plain.1);
        for registers in [
            &[][..],
            &[(0x7FFF_0000_0000, 1)],
            &[(0x8000_0000_0000, 1)],
            &[(0xFED8_0000, 1), (u64::MAX, 1)],
        ]
        {
            let drawn = draw_direct_map_base(
                12345,
                floor,
                KERNEL_LINK_BASE,
                ceiling,
                registers.iter().copied(),
            );
            assert_eq!(drawn, plain, "{registers:x?}");
        }
    }

    #[test]
    fn direct_map_window_limited_falls_back_to_floor()
    {
        // Sv39: 256 GiB kernel half, huge RAM leaves < 2 slots.
        let floor = 0xFFFF_FFC0_0000_0000;
        let image = KERNEL_LINK_BASE;
        let ceiling = image - floor - DIRECT_MAP_GUARD; // exactly one slot region
        let (base, limited) = direct_map_base(0xABCD, floor, image, ceiling);
        assert_eq!(base, floor);
        assert!(limited);
    }
}
