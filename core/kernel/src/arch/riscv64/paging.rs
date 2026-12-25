// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/paging.rs

//! RISC-V page table operations, parameterized over the active paging mode.
//!
//! Mirrors the x86-64 interface. [`map_page`] and [`map_large_page`] (kernel
//! page-table construction) draw intermediate frames from the [`PoolState`]
//! the caller supplies: the BSS-resident seed, then the Phase 3 carve of RAM,
//! each resolved by `PoolState::phys_to_virt`. The user-mapping functions draw them
//! from `crate::mm::kernel_pt_pool` ([`map_user_page`]) or the address space's
//! growth pool ([`map_user_page_pooled`]).
//!
//! # Index layout
//! The mode negotiated at boot ([`PagingMode`]: Sv39, Sv48, or Sv57) fixes
//! the level count (3, 4, or 5). Every level indexes 512 entries with 9 VA
//! bits above the 12-bit page offset; level 0 is the 4 KiB leaf tier and the
//! root sits at `levels - 1`. Walkers load the mode once per entry point and
//! loop from the root down ([`boot_protocol::riscv_paging::vpn_index`] is the
//! per-level index).
//!
//! # PTE layout (identical in every mode)
//! Bits \[53:10\]: PPN (physical page number, 44 bits).
//! Bit 0: V (Valid). Bit 1: R (Read). Bit 2: W (Write). Bit 3: X (Execute).
//! Bits \[9:8\]: RSW, ignored by hardware: a user leaf's grant
//! (`encoding::PTE_GRANT_WRITE`, `encoding::PTE_GRANT_EXECUTE`), a table
//! pointer's [`POOLED_TABLE`] mark.
//! Bits \[62:61\]: PBMT (Svpbmt page-based memory type; 00=PMA, 01=NC,
//! 10=IO). Bit 63: N (Svnapot naturally-aligned power-of-two contiguity).
//! Non-leaf: V=1, R=0, W=0, X=0. Leaf: V=1, at least one of R/W/X set.
//! A megapage (2 MiB) is a leaf installed at level 1 in every mode.
//!
//! Svpbmt, Svinval, and Svnapot are asserted by [`verify_paging_extensions`]
//! at boot (required per
//! [platform-requirements.md](../../../../../docs/platform-requirements.md));
//! the code paths below use them unconditionally.

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

pub use boot_protocol::riscv_paging::PagingMode;
use boot_protocol::riscv_paging::{next_level_boundary, vpn_index};

use crate::mm::paging::{EmptyTables, LeafGrant, PageFlags, PagingError, PoolState, UserAccess};

// ── Active paging mode ────────────────────────────────────────────────────────

/// The paging mode this hart booted under, as a raw `satp.MODE` value.
///
/// Written once by [`init_paging_mode`] at kernel entry, before any consumer
/// runs and before APs start (SBI `hart_start` plus the trampoline param
/// block provide the happens-before for secondary harts); read lock-free
/// everywhere after. The Sv48 default keeps host unit tests on today's
/// behaviour without an init call.
static PAGING_MODE: AtomicU8 = AtomicU8::new(PagingMode::Sv48 as u8);

/// Virtual base of the direct physical map, published once by
/// [`init_paging_mode`] from the bootloader's (possibly KASLR-randomized)
/// `BootInfo.direct_map_base` so the hot `phys_to_virt` path is a single
/// relaxed load plus add. The default is the Sv48 kernel-half base, keeping
/// host unit tests deterministic without an init call.
static DIRECT_MAP_BASE_VAL: AtomicU64 = AtomicU64::new(0xFFFF_8000_0000_0000);

/// The active mode's exclusive user-half top, resolved at [`init_paging_mode`].
static USER_VA_TOP_VAL: AtomicU64 = AtomicU64::new(0x0000_8000_0000_0000);

/// Publish the active paging mode and the direct-map base at kernel entry.
///
/// The bootloader hands the kernel a running translation regime; `satp.MODE`
/// is therefore the authoritative record of the negotiated mode. The
/// direct-map base comes from `BootInfo`: the mode's kernel-half base, or a
/// randomized base above it (KASLR). Halts the hart on an unrecognizable
/// MODE, a base below the mode's kernel half, or a misaligned base — this
/// runs pre-console, matching the silent-halt policy of `BootInfo`
/// validation.
#[cfg(not(test))]
pub fn init_paging_mode(info: &boot_protocol::BootInfo)
{
    let satp: u64;
    // SAFETY: reads the satp CSR only; always valid in S-mode.
    unsafe {
        core::arch::asm!("csrr {}, satp", out(reg) satp, options(nomem, nostack, preserves_flags));
    }
    let Some(mode) = PagingMode::from_satp_mode(satp >> 60)
    else
    {
        super::cpu::halt_loop();
    };
    let base = info.direct_map_base;
    if base < mode.kernel_va_base() || !base.is_multiple_of(1 << 30)
    {
        super::cpu::halt_loop();
    }
    PAGING_MODE.store(mode as u8, Ordering::Relaxed);
    DIRECT_MAP_BASE_VAL.store(base, Ordering::Relaxed);
    USER_VA_TOP_VAL.store(mode.user_va_top(), Ordering::Relaxed);
}

/// Test-build stub: host unit tests run with the [`PAGING_MODE`] default.
#[cfg(test)]
pub fn init_paging_mode(_info: &boot_protocol::BootInfo) {}

/// The active paging mode published at kernel entry.
#[expect(
    clippy::unreachable,
    reason = "the decode of PAGING_MODE cannot fail: its initialiser and its one store, in \
              init_paging_mode, write only PagingMode discriminants"
)]
pub fn paging_mode() -> PagingMode
{
    match PagingMode::from_satp_mode(u64::from(PAGING_MODE.load(Ordering::Relaxed)))
    {
        Some(mode) => mode,
        None => unreachable!(),
    }
}

/// Construct a `satp` value for `root_pa` under the active mode, ASID 0.
pub(super) fn make_kernel_satp(root_pa: u64) -> u64
{
    paging_mode().make_satp(root_pa, 0)
}

/// Base virtual address of the direct physical map: at or above the active
/// mode's kernel-half base, as published from `BootInfo` (KASLR).
#[inline]
pub fn direct_map_base() -> u64
{
    DIRECT_MAP_BASE_VAL.load(Ordering::Relaxed)
}

/// Exclusive upper bound of user-half virtual addresses under the active mode.
#[inline]
pub fn user_va_top() -> u64
{
    USER_VA_TOP_VAL.load(Ordering::Relaxed)
}

// ── PTE bit constants ─────────────────────────────────────────────────────────

/// Entry is valid.
const VALID: u64 = super::encoding::PTE_VALID;
/// Read permission.
const READ: u64 = super::encoding::PTE_READ;
/// Write permission.
const WRITE: u64 = super::encoding::PTE_WRITE;
/// Execute permission.
const EXECUTE: u64 = super::encoding::PTE_EXECUTE;
/// Accessed — pre-set in every leaf PTE the kernel builds.
///
/// Per RISC-V Privileged Spec §5.4.1, an implementation either updates the A
/// bit in hardware (Svadu, with `menvcfg.ADUE` set) or raises a page fault
/// when an access observes A=0 (Svade, the baseline the kernel requires).
/// Pre-setting it spares a new leaf that fault; a user leaf loses it only to
/// `SYS_ASPACE_HARVEST` ([`clear_user_accessed`]), and the fault path sets it
/// again ([`user_fault_is_spurious`]).
const ACCESSED: u64 = 1 << 6;
/// Dirty — pre-set in writable leaf PTEs (as ACCESSED; the fault path sets it
/// on a store to a writable leaf that lacks it).
const DIRTY: u64 = 1 << 7;
/// PPN field mask: bits \[53:10\], representing `(phys >> 12) << 10`.
const PPN_MASK: u64 = 0x003F_FFFF_FFFF_FC00;
/// A leaf at any level sets at least one of R/W/X; a table pointer has none.
const LEAF_BITS: u64 = READ | WRITE | EXECUTE;
/// Software bit (RSW, reserved for supervisor software and ignored by
/// hardware) set in a table-pointer entry whose table frame came from the
/// address space's own page-table pool (`rv_walk_or_alloc_pooled`). A
/// reclaiming unmap frees an empty table to that pool only when its parent
/// entry carries this bit; tables from `kernel_pt_pool` (the kernel-direct
/// `map_page` path) do not. On a leaf, the same bit is the grant's write
/// (`encoding::PTE_GRANT_WRITE`); every reader of this one first checks that
/// the entry is a table pointer (no R, W or X).
const POOLED_TABLE: u64 = 1 << 8;
/// Svpbmt PBMT field, bits \[62:61\]: 00=PMA (defer to platform memory
/// attributes), 01=NC (non-cacheable idempotent main memory), 10=IO.
const PBMT_MASK: u64 = super::encoding::PTE_PBMT_MASK;
/// U bit (bit 4): the page is reachable from U-mode.
const USER: u64 = super::encoding::PTE_USER;
/// PBMT=IO, the device-MMIO memory type (`encoding::PTE_PBMT_IO`).
#[cfg(test)]
const PBMT_IO: u64 = super::encoding::PTE_PBMT_IO;

// ── PageTableEntry ────────────────────────────────────────────────────────────

/// A 64-bit RISC-V page table entry (PTE).
#[derive(Clone, Copy, Default)]
#[repr(transparent)]
pub struct PageTableEntry(pub u64);

#[expect(
    clippy::verbose_bit_mask,
    reason = "`phys & 0xFFF == 0` is idiomatic for alignment assertions; the `trailing_zeros()` \
              alternative is less readable here"
)]
impl PageTableEntry
{
    /// Construct a non-leaf entry pointing to a child table at `phys`.
    ///
    /// V=1, R=0, W=0, X=0. PPN holds `phys >> 12`. `phys` must be 4 KiB-aligned.
    pub fn new_table(phys: u64) -> Self
    {
        debug_assert!(phys & 0xFFF == 0, "table PA not 4 KiB-aligned");
        // PPN in bits [53:10] = (phys >> 12) << 10.
        Self(VALID | ((phys >> 2) & PPN_MASK))
    }

    /// Construct a 4 KiB leaf page entry with `flags`.
    ///
    /// `phys` must be 4 KiB-aligned.
    ///
    /// `flags.cache` selects the Svpbmt memory type
    /// (`encoding::pbmt_bits`): PMA, deferring to the platform's physical
    /// memory attributes, for write-back; NC for write-through; IO for
    /// uncacheable.
    pub fn new_page(phys: u64, flags: PageFlags) -> Self
    {
        debug_assert!(phys & 0xFFF == 0, "page PA not 4 KiB-aligned");
        // Pre-set A (and D for writable leaves): see `ACCESSED` for the
        // Priv-Spec §5.4.1 Svade / Svadu rationale.
        let mut bits = VALID | ACCESSED | ((phys >> 2) & PPN_MASK);
        if flags.readable
        {
            bits |= READ;
        }
        if flags.writable
        {
            bits |= WRITE | DIRTY;
        }
        if flags.executable
        {
            bits |= EXECUTE;
        }
        bits |= super::encoding::pbmt_bits(flags.cache);
        Self(bits)
    }

    /// Construct a 4 KiB supervisor shadow-stack leaf for `phys`: writable and
    /// not readable nor executable, the shadow-stack encoding while
    /// `menvcfg.SSE` is set (reserved while it is clear), accessed and dirty as
    /// every writable leaf the kernel builds. Ordinary stores fault on it; the
    /// shadow-stack instructions write it, and ordinary loads read it.
    pub fn new_shadow_stack_page(phys: u64) -> Self
    {
        debug_assert!(phys & 0xFFF == 0, "page PA not 4 KiB-aligned");
        Self(VALID | WRITE | ACCESSED | DIRTY | ((phys >> 2) & PPN_MASK))
    }

    /// Construct a 2 MiB megapage entry (leaf at VPN\[1\] level) with `flags`.
    ///
    /// `phys` must be 2 MiB-aligned.
    pub fn new_large_page(phys: u64, flags: PageFlags) -> Self
    {
        debug_assert!(phys & 0x1F_FFFF == 0, "large page PA not 2 MiB-aligned");
        // Same encoding as new_page; the "large" nature is conveyed by level.
        Self::new_page(phys, flags)
    }

    /// Return the physical address encoded in this entry.
    ///
    /// Extracts PPN from bits \[53:10\] and shifts left by 12.
    pub fn phys_addr(self) -> u64
    {
        // PPN is (bits & PPN_MASK) >> 10, then PA = PPN << 12 = PPN << 12.
        // Combined: (bits & PPN_MASK) >> 10 << 12 = (bits & PPN_MASK) << 2.
        (self.0 & PPN_MASK) << 2
    }

    /// Return `true` if the Valid bit is set.
    pub fn is_present(self) -> bool
    {
        self.0 & VALID != 0
    }
}

// ── NAPOT contiguity (Svnapot) ────────────────────────────────────────────────
// 64 KiB Svnapot groups: 16 index-aligned 4 KiB user leaves carrying N=1 and
// ppn[3:0]=0b1000, of any memory type. Eligibility, the no-flush and
// demote-before-divergence invariants, the A and D rules and the reader rules
// are in core/kernel/docs/memory-internals.md § NAPOT Contiguity (RISC-V). A
// 16-slot group is index-aligned, so it never crosses an L0 table.

/// Svnapot N bit: this leaf is one member of a NAPOT group.
const NAPOT: u64 = 1 << 63;
/// Pages per 64 KiB NAPOT group (the only size RVA23 mandates).
const NAPOT_64K_PAGES: usize = 16;
/// The 64 KiB size encoding, `ppn[3:0] = 0b1000`, in PTE bit position.
const NAPOT_64K_PPN: u64 = 0b1000 << 10;
/// The bits each member of a group keeps as its own: A and D, which a hart
/// may set on whichever alias it reads (Svadu) and the fault path sets on
/// every alias ([`user_fault_is_spurious`]). Every other bit of a member is
/// the group's.
const MEMBER_OWN: u64 = ACCESSED | DIRTY;

/// Physical address this leaf maps for `virt`, NAPOT-aware: a NAPOT member
/// repurposes `ppn[3:0]` as the size encoding, so PA bits \[15:12\] come
/// from the VA instead.
fn leaf_phys(pte: PageTableEntry, virt: u64) -> u64
{
    if pte.0 & NAPOT != 0
    {
        (pte.phys_addr() & !0xF000) | (virt & 0xF000)
    }
    else
    {
        pte.phys_addr()
    }
}

/// The bits, outside [`MEMBER_OWN`], that every member of a NAPOT group
/// holds when the 16 leaf words `group` may be promoted: each a valid leaf
/// not already a member, with identical bits outside the PPN and
/// [`MEMBER_OWN`], and PPNs contiguous from a 64 KiB-aligned base. `None`
/// otherwise. The memory type takes no part beyond being identical.
fn napot_template(group: &[u64; NAPOT_64K_PAGES]) -> Option<u64>
{
    let [base, ..] = *group;
    if base & VALID == 0 || base & LEAF_BITS == 0 || base & NAPOT != 0
    {
        return None;
    }
    let base_pa = PageTableEntry(base).phys_addr();
    if base_pa & 0xFFFF != 0
    {
        return None;
    }
    let attrs = base & !PPN_MASK & !MEMBER_OWN;
    let contiguous = group.iter().zip((base_pa..).step_by(4096)).all(|(&e, pa)| {
        e & !PPN_MASK & !MEMBER_OWN == attrs && PageTableEntry(e).phys_addr() == pa
    });
    contiguous.then_some(attrs | NAPOT | ((base_pa >> 2) & PPN_MASK) | NAPOT_64K_PPN)
}

/// Whether the page at `virt` mapping the frame at `phys` sits where a NAPOT
/// group needs it: PA bits \[15:12\] equal VA bits \[15:12\], since a group maps
/// slot `i` to its 64 KiB-aligned base plus `i` pages. A page that does not
/// can be in no group, so the map and protect paths skip
/// [`try_promote_napot_64k`] on this one compare.
fn napot_congruent(virt: u64, phys: u64) -> bool
{
    (virt ^ phys) & 0xF000 == 0
}

/// Rewrite the aligned 16-slot group containing `virt` as one 64 KiB NAPOT
/// translation when its leaves are eligible ([`napot_template`]); otherwise
/// leave the table untouched. Each slot keeps its own A and D
/// ([`MEMBER_OWN`]): the rewrite is one compare-and-swap loop per slot, so a
/// bit the fault path or a Svadu hart sets meanwhile is kept.
///
/// Runs under `pt_lock` and needs no TLB flush, per
/// [memory-internals.md](../../../docs/memory-internals.md) § NAPOT Contiguity (RISC-V).
fn try_promote_napot_64k(l0: &mut [PageTableEntry; 512], virt: u64)
{
    // Every map and protect of a user page comes here, and most groups are
    // not eligible: reject on the group's first and last slots before
    // reading all 16 (a group filled in VA order completes at its last slot).
    let first = vpn_index(0, virt) & !(NAPOT_64K_PAGES - 1);
    let end_eligible = |i: usize, l0: &mut [PageTableEntry; 512]| {
        l0.get_mut(i)
            .is_some_and(|slot| leaf_word(slot).load(Ordering::Relaxed) & (VALID | NAPOT) == VALID)
    };
    if !end_eligible(first, l0) || !end_eligible(first | (NAPOT_64K_PAGES - 1), l0)
    {
        return;
    }
    let Some(group) = napot_group(l0, virt)
    else
    {
        return;
    };
    let words: [u64; NAPOT_64K_PAGES] = group
        .each_mut()
        .map(|slot| leaf_word(slot).load(Ordering::Relaxed));
    let Some(template) = napot_template(&words)
    else
    {
        return;
    };
    for slot in group.iter_mut()
    {
        let _ = leaf_word(slot).try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            Some((cur & MEMBER_OWN) | template)
        });
    }
}

/// Write the 16 empty slots of the group of `l0` holding `virt` as one NAPOT
/// group whose page `i` maps the frame `i` pages above that of `first_leaf`,
/// a valid user leaf word at a 64 KiB-aligned frame: `true` once written,
/// `false`, writing nothing, when a slot of the group holds a valid leaf.
///
/// The first pass stores the 16 per-page leaves; only after a store-store
/// fence does the second turn each into a NAPOT member, by one atomic XOR of
/// its N bit and `ppn[3:0]` that keeps the slot's A and D. A member a hart
/// reads therefore never covers a page whose own leaf is not yet stored, and
/// each member translates its VA as the per-page leaf did, as for
/// [`try_promote_napot_64k`]'s rewrite.
///
/// Runs under `pt_lock`; the slots were empty, so no TLB holds a translation
/// the write could make stale.
fn install_napot_group(l0: &mut [PageTableEntry; 512], virt: u64, first_leaf: u64) -> bool
{
    debug_assert!(
        PageTableEntry(first_leaf)
            .phys_addr()
            .is_multiple_of(NAPOT_64K_BYTES)
    );
    let Some(group) = napot_group(l0, virt)
    else
    {
        return false;
    };
    if group
        .iter_mut()
        .any(|slot| leaf_word(slot).load(Ordering::Relaxed) & VALID != 0)
    {
        return false;
    }
    // Page `i` of the group: `ppn[3:0]` of the aligned first frame is zero,
    // so adding `i` there sets it to `i`.
    for (i, slot) in (0u64..).zip(group.iter_mut())
    {
        leaf_word(slot).store(first_leaf | i.wrapping_shl(10), Ordering::Relaxed);
    }
    core::sync::atomic::fence(Ordering::Release);
    for (i, slot) in (0u64..).zip(group.iter_mut())
    {
        // `ppn[3:0]` from `i` to the size encoding, and N set.
        leaf_word(slot).fetch_xor(
            NAPOT | (i.wrapping_shl(10) ^ NAPOT_64K_PPN),
            Ordering::Relaxed,
        );
    }
    true
}

/// Restore the 16 per-page PTEs of the NAPOT group containing `virt`
/// (clear N, rewrite each slot's true `ppn[3:0]`), each slot keeping its own
/// A and D as [`try_promote_napot_64k`] keeps them, then set on every page the
/// A and D any member holds: a hart may have recorded an access to one page on
/// another alias, so a member's own bits do not say which page was accessed,
/// and the group's are given to each (an over-report, never an
/// under-report). No-op when the slot is not a NAPOT member.
///
/// Runs under `pt_lock`. Demotion needs no flush of its own, and every
/// writer must demote before a slot of the group diverges; both invariants
/// are in [memory-internals.md](../../../docs/memory-internals.md) § NAPOT
/// Contiguity (RISC-V).
fn demote_napot_64k(l0: &mut [PageTableEntry; 512], virt: u64)
{
    let Some(group) = napot_group(l0, virt)
    else
    {
        return;
    };
    let Some(first) = group.first_mut()
    else
    {
        return;
    };
    let member = leaf_word(first).load(Ordering::Relaxed);
    if member & NAPOT == 0
    {
        return;
    }
    let attrs = member & !PPN_MASK & !NAPOT & !MEMBER_OWN;
    let base_pa = PageTableEntry(member).phys_addr() & !0xF000;
    for (slot, pa) in group.iter_mut().zip((base_pa..).step_by(4096))
    {
        let page = attrs | ((pa >> 2) & PPN_MASK);
        let _ = leaf_word(slot).try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            Some((cur & MEMBER_OWN) | page)
        });
    }
    // Every slot is a page of its own now, so no hart records an access on
    // another alias any more (a Svadu update of a word that changed walks
    // again); under `pt_lock` only A and D change meanwhile, so OR-ing them
    // in keeps every other bit.
    let group_bits = group.iter_mut().fold(0, |bits, slot| {
        bits | (leaf_word(slot).load(Ordering::Relaxed) & MEMBER_OWN)
    });
    for slot in group.iter_mut()
    {
        leaf_word(slot).fetch_or(group_bits, Ordering::Relaxed);
    }
}

/// Whether any member of the NAPOT group holding `virt`'s leaf has its A
/// bit set: the accessed state of each page of the group, since a hart may
/// set A on any alias of the page it accessed.
fn napot_group_accessed(l0: &mut [PageTableEntry; 512], virt: u64) -> bool
{
    napot_group(l0, virt).is_some_and(|group| {
        group
            .iter_mut()
            .any(|slot| leaf_word(slot).load(Ordering::Relaxed) & ACCESSED != 0)
    })
}

/// Set `bits` (A, or A and D) on every alias of the NAPOT group holding
/// `virt`, whose member word is `member`: each slot by one compare-and-swap
/// loop that skips a slot no longer an alias of the group (its word differs
/// from `member` outside [`MEMBER_OWN`], since a writer under `pt_lock`
/// demoted or replaced it meanwhile) and a slot that already holds `bits`.
fn napot_set_bits(l0: &mut [PageTableEntry; 512], virt: u64, member: u64, bits: u64)
{
    let Some(group) = napot_group(l0, virt)
    else
    {
        return;
    };
    let alias = member & !MEMBER_OWN;
    for slot in group.iter_mut()
    {
        let _ = leaf_word(slot).try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            (cur & !MEMBER_OWN == alias && cur & bits != bits).then_some(cur | bits)
        });
    }
}

/// Bytes a NAPOT group maps.
const NAPOT_64K_BYTES: u64 = (NAPOT_64K_PAGES as u64) * 4096;

/// Whether a harvest of `[virt_base, virt_end)` may clear the members of the
/// 64 KiB group holding page `va`: the group lies wholly in the span, and
/// `reported` names every page of it. A hart may record an access to one page
/// of a group on another alias, so a group is cleared whole or not at all.
fn napot_group_clearable(
    va: u64,
    virt_base: u64,
    virt_end: u64,
    reported: &impl Fn(u64) -> bool,
) -> bool
{
    let start = va & !(NAPOT_64K_BYTES - 1);
    let end = start.saturating_add(NAPOT_64K_BYTES);
    start >= virt_base && end <= virt_end && (start..end).step_by(4096).all(reported)
}

/// The aligned 16-slot NAPOT group of `l0` that holds `virt`'s leaf. A table is
/// 32 whole groups and a leaf index is below 512, so the `None` arm is never
/// taken.
fn napot_group(
    l0: &mut [PageTableEntry; 512],
    virt: u64,
) -> Option<&mut [PageTableEntry; NAPOT_64K_PAGES]>
{
    let (groups, _) = l0.as_chunks_mut::<NAPOT_64K_PAGES>();
    groups.get_mut(vpn_index(0, virt) / NAPOT_64K_PAGES)
}

/// Whether `virt`'s leaf in `l0` is a member of a NAPOT group.
fn is_napot(l0: &[PageTableEntry; 512], virt: u64) -> bool
{
    entry(l0, 0, virt).is_some_and(|e| e.0 & NAPOT != 0)
}

// ── Large user leaves ─────────────────────────────────────────────────────────
// A 2 MiB-aligned window whose 512 user leaves map one 2 MiB-aligned run of
// frames with the same bits is held as one level-1 leaf (a megapage): a cache
// of the 512 translations, which every operation reads and changes as those
// leaves. Promotion, demotion and their invariants are in
// core/kernel/docs/memory-internals.md § Large Leaves.

/// Pages one megapage maps: a whole leaf table's worth.
const LARGE_LEAF_PAGES: usize = 512;
/// Bytes one megapage maps.
const LARGE_LEAF_BYTES: u64 = 0x20_0000;
/// The NAPOT size field, `ppn[3:0]`, in PTE bit position.
const NAPOT_PPN_FIELD: u64 = 0xF << 10;

/// Whether `e`, a level-1 entry, is a user megapage: valid, with U and one
/// of R, W and X set. The user mapping path makes no other leaf above level 0.
fn is_user_large_leaf(e: PageTableEntry) -> bool
{
    e.0 & (VALID | USER) == VALID | USER && e.0 & LEAF_BITS != 0
}

/// The user megapage that stands for the 512 4 KiB leaf words of a window,
/// `word(i)` being slot `i`'s, or `None` when they are not one translation:
/// each a valid user leaf of the PMA memory type (PBMT clear, write-back),
/// with the same bits outside the PPN, [`MEMBER_OWN`] and N, a NAPOT member
/// carrying the 64 KiB size encoding, and frames ([`leaf_phys`]) contiguous
/// from a 2 MiB-aligned base. The leaf holds the A and D any word holds.
fn large_leaf_of(mut word: impl FnMut(usize) -> u64) -> Option<u64>
{
    let first = word(0);
    if first & (VALID | USER) != VALID | USER || first & LEAF_BITS == 0 || first & PBMT_MASK != 0
    {
        return None;
    }
    let base = leaf_phys(PageTableEntry(first), 0);
    if base & (LARGE_LEAF_BYTES - 1) != 0
    {
        return None;
    }
    let attrs = first & !PPN_MASK & !MEMBER_OWN & !NAPOT;
    let mut own = 0;
    let pages = (0u64..).step_by(4096).zip((base..).step_by(4096));
    for (i, (offset, pa)) in (0..LARGE_LEAF_PAGES).zip(pages)
    {
        let e = word(i);
        let encoded = e & NAPOT == 0 || e & NAPOT_PPN_FIELD == NAPOT_64K_PPN;
        if e & !PPN_MASK & !MEMBER_OWN & !NAPOT != attrs
            || !encoded
            || leaf_phys(PageTableEntry(e), offset) != pa
        {
            return None;
        }
        own |= e;
    }
    Some(attrs | (own & MEMBER_OWN) | ((base >> 2) & PPN_MASK))
}

/// The frame the megapage `leaf` maps at `va`, an address of its window.
fn large_leaf_frame(leaf: u64, va: u64) -> u64
{
    PageTableEntry(leaf).phys_addr() | (va & (LARGE_LEAF_BYTES - 1) & !0xFFF)
}

/// The 4 KiB leaf the user megapage `leaf` stands for at `va`, an address of
/// its window: the leaf's bits at [`large_leaf_frame`]. Every reader that
/// reports a page of a megapage reports this word, so it sees the leaf the
/// page would have without the promotion.
fn large_leaf_member(leaf: u64, va: u64) -> u64
{
    (leaf & !PPN_MASK) | ((large_leaf_frame(leaf, va) >> 2) & PPN_MASK)
}

/// The NAPOT member a demotion of the user megapage `leaf` writes at `va`,
/// an address of its window: the 64 KiB group holding the page, as
/// [`install_napot_group`] makes one, with the leaf's A and D. Every group of
/// a megapage is eligible for NAPOT ([`napot_template`]), so the demoted
/// table holds what the map path would have left.
fn large_leaf_napot_member(leaf: u64, va: u64) -> u64
{
    let group = large_leaf_frame(leaf, va) & !(NAPOT_64K_BYTES - 1);
    (leaf & !PPN_MASK) | NAPOT | ((group >> 2) & PPN_MASK) | NAPOT_64K_PPN
}

// ── Table frame access ────────────────────────────────────────────────────────

/// Reinterpret a 4 KiB pool frame as an array of 512 PTEs.
///
/// # Safety
/// `frame_va` must be the virtual address of a valid, writable, 4 KiB-aligned
/// pool frame. No other mutable reference to the same frame may exist.
unsafe fn table_at(frame_va: u64) -> &'static mut [PageTableEntry; 512]
{
    // SAFETY: frame_va is a valid direct-map VA; caller guarantees page table frame
    // is allocated, writable, 4 KiB-aligned, and exclusively owned.
    unsafe { &mut *(frame_va as *mut [PageTableEntry; 512]) }
}

/// The entry of `table` that `va` selects at `level`. `vpn_index` keeps nine
/// VA bits, so every index it returns names one of the 512 entries and the
/// `None` arm, which each caller sends down its own error or early return, is
/// never taken.
fn entry_mut(
    table: &mut [PageTableEntry; 512],
    level: usize,
    va: u64,
) -> Option<&mut PageTableEntry>
{
    table.get_mut(vpn_index(level, va))
}

/// The value of the entry of `table` that `va` selects at `level`
/// ([`entry_mut`]).
fn entry(table: &[PageTableEntry; 512], level: usize, va: u64) -> Option<PageTableEntry>
{
    table.get(vpn_index(level, va)).copied()
}

/// Read entry `index` of the 512-entry table at `table_va` without forming a
/// reference to the table.
///
/// # Safety
/// `table_va` must address a readable, 8-byte-aligned 512-entry table and
/// `index` must be below 512.
unsafe fn read_entry(table_va: u64, index: usize) -> PageTableEntry
{
    debug_assert!(index < 512);
    // SAFETY: index is below 512, so the entry lies inside the table (caller contract).
    let entry = unsafe { (table_va as *const PageTableEntry).add(index) };
    // SAFETY: per the caller contract the table is readable and aligned.
    unsafe { entry.read() }
}

// ── Level descent ─────────────────────────────────────────────────────────────

/// Level of the root table under the active mode: 4 (Sv57), 3 (Sv48) or 2 (Sv39).
fn root_level() -> usize
{
    // A mode has three to five levels, so the subtraction never saturates.
    paging_mode().levels().saturating_sub(1)
}

/// The levels of `(stop, top]`, from `top` down: the tables a descent from a
/// table at level `top` to the table at level `stop` reads an entry of.
fn levels_above(stop: usize, top: usize) -> impl Iterator<Item = usize>
{
    (stop..=top).rev().take_while(move |&level| level > stop)
}

/// Descend from the table at `root_va` to the table at level `stop`,
/// resolving-or-allocating a child at each level in `(stop, top]` via
/// `ensure`. `ensure` returns the child table's *virtual* address, so each
/// caller supplies its own PA→VA translation alongside its allocator.
///
/// # Errors
/// The first error `ensure` returns, and [`PagingError::OutOfFrames`] for an
/// entry [`entry_mut`] does not find.
///
/// # Safety
/// `root_va` must be the VA of a valid, exclusively-owned table frame at
/// level `top`, and `ensure` must return the VA of a valid, exclusively-owned
/// table frame for every entry it is handed.
#[expect(
    clippy::inline_always,
    reason = "each walk instance has one caller, which the per-page map and protect inline at \
              both their callers; out of line, every map pays a call for the walk"
)]
#[inline(always)]
unsafe fn descend_alloc(
    root_va: u64,
    virt: u64,
    top: usize,
    stop: usize,
    mut ensure: impl FnMut(&mut PageTableEntry) -> Result<u64, PagingError>,
) -> Result<&'static mut [PageTableEntry; 512], PagingError>
{
    // SAFETY: root_va is a valid exclusively-owned table frame (caller contract).
    let mut table = unsafe { table_at(root_va) };
    for level in levels_above(stop, top)
    {
        let child_va = ensure(entry_mut(table, level, virt).ok_or(PagingError::OutOfFrames)?)?;
        // SAFETY: ensure returned the VA of a valid exclusively-owned table frame.
        table = unsafe { table_at(child_va) };
    }
    Ok(table)
}

/// Walk existing tables from `root_va` down to level `stop`, translating
/// child physical addresses through `to_virt`. Returns `None` when any entry
/// on the path is absent or is a large leaf (R/W/X set above `stop`) — a
/// leaf's PPN points at data, not a child table, and must not be descended.
///
/// # Safety
/// `root_va` must be the VA of a valid table frame at level `top` whose
/// reachable child frames are all live; `to_virt` must map their physical
/// addresses to valid VAs.
#[cfg(not(test))]
unsafe fn descend_existing(
    root_va: u64,
    virt: u64,
    top: usize,
    stop: usize,
    to_virt: impl Fn(u64) -> u64,
) -> Option<&'static mut [PageTableEntry; 512]>
{
    // SAFETY: root_va is a valid table frame (caller contract).
    let mut table = unsafe { table_at(root_va) };
    for level in levels_above(stop, top)
    {
        let e = entry(table, level, virt)?;
        if !e.is_present() || e.0 & LEAF_BITS != 0
        {
            return None;
        }
        // SAFETY: present non-leaf entry points at a live child table frame.
        table = unsafe { table_at(to_virt(e.phys_addr())) };
    }
    Some(table)
}

// ── Mapping functions ─────────────────────────────────────────────────────────

/// Map VA `virt` → PA `phys` as a 4 KiB page with `flags`.
///
/// # Errors
/// `PagingError::OutOfFrames` if the pool cannot supply an intermediate frame.
pub fn map_page(
    root_va: u64,
    virt: u64,
    phys: u64,
    flags: PageFlags,
    pool: &mut PoolState,
) -> Result<(), PagingError>
{
    // SAFETY: root_va is the VA of a valid root frame allocated from pool;
    // walk_or_alloc yields pool frames whose VAs pool.phys_to_virt resolves.
    let l0 = unsafe {
        descend_alloc(root_va, virt, root_level(), 0, |e| {
            walk_or_alloc(e, pool).map(|pa| pool.phys_to_virt(pa))
        })?
    };
    *entry_mut(l0, 0, virt).ok_or(PagingError::OutOfFrames)? =
        PageTableEntry::new_page(phys, flags);
    Ok(())
}

/// Map VA `virt` → PA `phys` as a 2 MiB megapage with `flags`.
///
/// Installs a leaf entry at level 1; no leaf-level table is allocated.
///
/// # Errors
/// `PagingError::OutOfFrames` if the pool cannot supply an intermediate frame.
pub fn map_large_page(
    root_va: u64,
    virt: u64,
    phys: u64,
    flags: PageFlags,
    pool: &mut PoolState,
) -> Result<(), PagingError>
{
    // SAFETY: root_va is the VA of a valid root frame allocated from pool;
    // walk_or_alloc yields pool frames whose VAs pool.phys_to_virt resolves.
    let l1 = unsafe {
        descend_alloc(root_va, virt, root_level(), 1, |e| {
            walk_or_alloc(e, pool).map(|pa| pool.phys_to_virt(pa))
        })?
    };
    *entry_mut(l1, 1, virt).ok_or(PagingError::OutOfFrames)? =
        PageTableEntry::new_large_page(phys, flags);
    Ok(())
}

/// Return the child table physical address from `entry`, allocating and
/// zeroing a new pool frame when the entry is not present.
#[expect(
    clippy::similar_names,
    reason = "frame_va and frame_pa are a VA/PA pair — the similarity is intentional"
)]
fn walk_or_alloc(entry: &mut PageTableEntry, pool: &mut PoolState) -> Result<u64, PagingError>
{
    if entry.is_present()
    {
        Ok(entry.phys_addr())
    }
    else
    {
        let (frame_va, frame_pa) = pool.alloc_frame()?;
        // SAFETY: frame_va is a freshly allocated, exclusively-owned pool frame;
        // write_bytes zeroes exactly one 4 KiB page.
        unsafe {
            core::ptr::write_bytes(frame_va as *mut u8, 0, 4096);
        }
        *entry = PageTableEntry::new_table(frame_pa);
        Ok(frame_pa)
    }
}

// ── Hardware operations ───────────────────────────────────────────────────────

/// Write `satp` to point at `root_phys` without executing `sfence.vma`.
///
/// Used when transitioning to idle where stale user TLB entries are harmless
/// (kernel code only touches kernel-mapped addresses). The caller is
/// responsible for ensuring the next user-mode transition goes through
/// `AddressSpace::activate`, which either flushes ([`activate`], untagged) or
/// loads the space under its own ASID ([`activate_tagged`], with the generation
/// check), so a stale user entry is never used.
///
/// # Safety
/// `root_phys` must be a valid page table root with correct kernel mappings.
#[cfg(not(test))]
pub unsafe fn write_satp_no_fence(root_phys: u64)
{
    let satp = make_kernel_satp(root_phys);
    // SAFETY: satp CSR write is safe in S-mode; root_phys is valid.
    unsafe {
        core::arch::asm!(
            "csrw satp, {}",
            in(reg) satp,
            options(nostack),
        );
    }
}

/// Activate the given page table root by writing `satp` and flushing the TLB.
///
/// # Safety
/// `root_phys` must be a valid page table root. The page tables must map
/// the currently executing code, the kernel stack, and the direct map.
#[cfg(not(test))]
pub unsafe fn activate(root_phys: u64)
{
    let satp = make_kernel_satp(root_phys);
    // SAFETY: satp write switches the active page table; root_phys is a valid root frame;
    // caller guarantees tables map current code, stack, and direct map. sfence.vma flushes
    // TLB. RISC-V S-mode architecture primitive.
    unsafe {
        core::arch::asm!(
            "csrw satp, {}",
            "sfence.vma zero, zero",
            in(reg) satp,
            options(nostack),
        );
    }
}

/// Activate the tables rooted at `root_phys` under ASID `tag` **without**
/// issuing `sfence.vma`.
///
/// Encodes `tag` into `satp[59:44]` and the root PPN into `satp[43:0]`; cached
/// translations for `tag` and every other ASID survive (the context-switch fast
/// path). The caller is responsible for any ASID invalidation required for
/// correctness (the generation check in `AddressSpace::activate`).
///
/// # Safety
/// Must execute in S-mode on a hart with a non-zero implemented ASID width.
/// `root_phys` must be a valid root mapping the currently executing code,
/// the active stack, and the direct map.
#[cfg(not(test))]
pub unsafe fn activate_tagged(root_phys: u64, tag: u16)
{
    let satp = paging_mode().make_satp(root_phys, tag);
    // SAFETY: satp write switches the active root and ASID; the deliberate
    // absence of sfence.vma retains cached translations; caller guarantees the
    // tables map current code, stack, and the direct map.
    unsafe {
        core::arch::asm!(
            "csrw satp, {}",
            in(reg) satp,
            options(nostack),
        );
    }
}

/// Per-CPU enable of ASID-tagged TLBs: report the number of hardware tags
/// (ASIDs) this hart implements.
///
/// Called on the BSP and every AP. RISC-V needs no per-hart enable bit — the
/// ASID is written directly into `satp` — so this only probes the implemented
/// width. The BSP uses the returned count to seed the tag pool.
///
/// ASID-tagged TLBs are required by the platform baseline
/// ([platform-requirements.md](../../../../../docs/platform-requirements.md)); a
/// hart with a zero-width `satp` ASID field is refused here. The check lives
/// here, not in `cpu::verify_baseline`, because `satp` cannot be safely probed
/// before the kernel page tables are active.
///
/// # Safety
/// Must execute in S-mode with `satp` holding a valid root (Phase 5 onward).
#[cfg(not(test))]
pub unsafe fn enable_tagged_tlb() -> usize
{
    // SAFETY: caller's contract (S-mode, valid satp).
    let bits = unsafe { super::cpu::probe_asid_bits() };
    if bits == 0
    {
        crate::fatal("RISC-V ASID-tagged TLB unsupported");
    }
    1usize << bits
}

/// No-op on RISC-V: the XN/NX mechanism is always available via PTE X bit.
///
/// # Safety
/// No preconditions: the body is empty; the `unsafe` qualifier matches the
/// x86-64 surface.
#[cfg(not(test))]
pub unsafe fn enable_nx() {}

/// Refuse to boot unless the bootloader confirmed the RVA23-required
/// supervisor paging extensions — Svpbmt, Svinval, Svnapot — on every
/// enabled hart.
///
/// Called once on the BSP. The capability bits are the conservative
/// per-bit `AND` across all enabled harts, computed by the bootloader's
/// firmware-table parse, so a BSP-only check covers the machine. After
/// this gate the paging code uses the three extensions unconditionally,
/// per the subsystem-gate policy in
/// [platform-requirements.md](../../../../../docs/platform-requirements.md).
///
/// Must be called after `platform::capture_kernel_mmio()` and before the
/// first userspace mapping or TLB shootdown.
///
/// # Safety
/// Must execute in supervisor mode from a single-threaded boot context.
#[cfg(not(test))]
pub unsafe fn verify_paging_extensions()
{
    let km = crate::platform::kernel_mmio();
    let required = [
        (boot_protocol::HART_CAP_SVPBMT, "Svpbmt"),
        (boot_protocol::HART_CAP_SVINVAL, "Svinval"),
        (boot_protocol::HART_CAP_SVNAPOT, "Svnapot"),
    ];
    for (bit, name) in required
    {
        if km.hart_caps & bit == 0
        {
            crate::kprintln!(emergency: "paging: {name} not advertised for every hart");
            crate::fatal("RVA23 supervisor paging extensions not advertised for every hart");
        }
    }
}

/// Read the current stack pointer (sp register).
pub fn read_stack_pointer() -> u64
{
    let sp: u64;
    // SAFETY: sp register read is always safe in S-mode; RISC-V architecture primitive.
    unsafe {
        core::arch::asm!("mv {}, sp", out(reg) sp, options(nostack, nomem));
    }
    sp
}

/// Rebase the boot stack from identity-mapped to the direct physical map.
///
/// Adds `direct_map_base` to `sp`, switching from VA == PA to
/// VA == `direct_map_base` + PA. Both mappings cover the same physical
/// frames; this eliminates the 64 KiB identity-map limit.
///
/// # Safety
/// Must be called exactly once, immediately after `activate`, while the
/// boot stack identity mapping is still valid. `direct_map_base` must be
/// the base of a direct physical map that covers all of physical RAM.
///
/// # Codegen invariant — `#[inline(never)]` plus no `options(nostack)`
/// This `asm!` block rewrites `sp` to its direct-map alias. Rust inline asm
/// cannot list `sp` as an output (it is a reserved register), so LLVM cannot
/// learn that this asm modifies `sp`, and may hoist sp-relative address
/// materialisation (`add reg, sp, imm`) in the caller to before the rebase,
/// producing a stale low-VA pointer. `#[inline(never)]` keeps the rebase an
/// opaque call; the caller additionally runs every post-rebase phase through
/// the `#[inline(never)]` `kernel_entry_post_rebase` boundary, which keeps
/// sp-derived values on the correct side of the rebase (see the comment at the
/// call in `kernel_entry`). Omitting `options(nostack)` keeps the asm's
/// declared contract truthful: the body modifies `sp`.
#[cfg(not(test))]
#[inline(never)]
pub unsafe fn rebase_boot_stack(direct_map_base: u64)
{
    // SAFETY: adding the direct-map offset to sp switches to the same
    // physical memory through the direct map virtual range. Both the
    // identity mapping (old) and direct map (new) are valid at this point.
    unsafe {
        core::arch::asm!(
            "add sp, sp, {base}",
            base = in(reg) direct_map_base,
        );
    }
}

/// No-op test stub.
///
/// # Safety
/// No preconditions: the body is empty; the signature matches the S-mode
/// implementation.
#[cfg(test)]
pub unsafe fn rebase_boot_stack(_direct_map_base: u64) {}

/// Read the current page table root physical address from `satp`.
///
/// Extracts PPN from `satp[43:0]` and converts to a physical address.
///
/// # Safety
/// Must be called in S-mode.
#[cfg(not(test))]
pub unsafe fn read_root_phys() -> u64
{
    let satp: u64;
    // SAFETY: satp CSR read is always safe in S-mode; RISC-V architecture primitive.
    unsafe {
        core::arch::asm!("csrr {}, satp", out(reg) satp, options(nostack, nomem));
    }
    // PPN is satp[43:0] (44 bits); physical address = PPN << 12. The mask must
    // exclude the ASID field (satp[59:44]) — a non-zero ASID under tagged TLBs
    // would otherwise leak into the returned address.
    (satp & 0x0000_0FFF_FFFF_FFFF) << 12
}

/// Map a single 4 KiB user page `virt` → `phys` in the page table rooted at
/// `root_virt`, allocating missing intermediate frames from the kernel PT
/// pool.
///
/// Sets U (user) bit so userspace can access the mapping, and records `grant`
/// in the leaf's RSW bits.
///
/// # Errors
/// Returns `Err(())` if the pool is exhausted.
///
/// # Safety
/// `root_virt` must be the direct-map virtual address of a valid 4 KiB user
/// root frame. `virt` must be in the lower (user) half. `phys` must be 4 KiB-aligned.
#[cfg(not(test))]
pub unsafe fn map_user_page(
    root_virt: u64,
    virt: u64,
    phys: u64,
    flags: crate::mm::paging::PageFlags,
    grant: LeafGrant,
) -> Result<crate::mm::paging::MapOutcome, ()>
{
    use crate::mm::paging::phys_to_virt;

    let top = root_level();
    // The user_va_top gate in the syscall layer keeps user VAs out of the
    // kernel half; a root index >= 256 here would clobber shared kernel-half
    // entries.
    debug_assert!(vpn_index(top, virt) < 256);
    // SAFETY: root_virt is the direct-map VA of a valid user root PT (caller
    // contract); rv_walk_or_alloc yields live PT frames resolvable via
    // phys_to_virt.
    let l0 = unsafe {
        descend_alloc(root_virt, virt, top, 0, |e| {
            rv_walk_or_alloc(e).map(phys_to_virt)
        })
    }
    .map_err(drop)?;
    install_user_leaf(l0, virt, phys, flags, grant).ok_or(())
}

/// Shared leaf-install tail of [`map_user_page`] / [`map_user_page_pooled`]:
/// demote any NAPOT group the slot belongs to (so the prior PTE read for
/// classification is always a plain per-page leaf), install the new leaf
/// with the U bit and the RSW bits of `grant`, classify the rewrite, and
/// promote the containing group when its 16 leaves are eligible
/// ([`try_promote_napot_64k`]), whatever their memory type. `None`,
/// installing nothing, when [`entry_mut`] finds no slot.
#[cfg(not(test))]
fn install_user_leaf(
    l0: &mut [PageTableEntry; 512],
    virt: u64,
    phys: u64,
    flags: crate::mm::paging::PageFlags,
    grant: LeafGrant,
) -> Option<crate::mm::paging::MapOutcome>
{
    if is_napot(l0, virt)
    {
        demote_napot_64k(l0, virt);
    }
    let mut pte = PageTableEntry::new_page(phys, flags);
    pte.0 |= USER | super::encoding::grant_bits(grant);
    let slot = entry_mut(l0, 0, virt)?;
    let prior = slot.0;
    *slot = pte;
    let outcome = classify_user_map(prior, pte.0);
    if napot_congruent(virt, phys)
    {
        try_promote_napot_64k(l0, virt);
    }
    Some(outcome)
}

/// Walk an existing page table entry or allocate a new child frame
/// from the kernel PT pool (`crate::mm::kernel_pt_pool`). A megapage is
/// refused with [`PagingError::OutOfFrames`]: only a window whose leaf table
/// came from the space's own pool is promoted, and this path has no pool to
/// demote from.
#[cfg(not(test))]
fn rv_walk_or_alloc(entry: &mut PageTableEntry) -> Result<u64, PagingError>
{
    if entry.is_present()
    {
        if entry.0 & LEAF_BITS != 0
        {
            return Err(PagingError::OutOfFrames);
        }
        return Ok(entry.phys_addr());
    }

    // Pool returns zero-filled pages; no further write_bytes needed.
    let frame_pa = crate::mm::kernel_pt_pool::alloc_pt_page().ok_or(PagingError::OutOfFrames)?;

    *entry = PageTableEntry::new_table(frame_pa);
    Ok(frame_pa)
}

/// Map a single 4 KiB user page, drawing intermediate page-table frames from
/// an `AddressSpaceObject`'s growth pool instead of the kernel page-table
/// pool. The leaf records `grant` in its RSW bits. A megapage that maps
/// `virt` is demoted first ([`demote_large_leaf`]), so the rewrite and its
/// classification see the 4 KiB leaf the page has.
///
/// # Safety
/// Same contract as [`map_user_page`], with the address space's `pt_lock`
/// held. `aso` must be the wrapper paired with the page table at
/// `root_virt`.
#[cfg(not(test))]
// Inlined into both its callers, a one-page SYS_MEM_MAP's map and each page of
// a longer one's piece: out of line, every map pays a call and its flags, grant
// and outcome through memory.
#[inline(always)]
pub unsafe fn map_user_page_pooled(
    root_virt: u64,
    virt: u64,
    phys: u64,
    flags: crate::mm::paging::PageFlags,
    grant: LeafGrant,
    aso: &crate::cap::object::AddressSpaceObject,
) -> Result<crate::mm::paging::MapOutcome, ()>
{
    use crate::mm::paging::phys_to_virt;

    let top = root_level();
    // Same kernel-half guard as map_user_page.
    debug_assert!(vpn_index(top, virt) < 256);
    // SAFETY: root_virt is the direct-map VA of a valid user root PT (caller
    // contract); rv_walk_or_alloc_pooled yields live PT frames resolvable via
    // phys_to_virt.
    let l0 = unsafe {
        descend_alloc(root_virt, virt, top, 0, |e| {
            rv_walk_or_alloc_pooled(e, aso).map(phys_to_virt)
        })
    }
    .map_err(drop)?;

    install_user_leaf(l0, virt, phys, flags, grant).ok_or(())
}

/// Pages one [`map_user_group_pooled`] call maps: one 64 KiB Svnapot group.
pub const USER_MAP_GROUP_PAGES: usize = NAPOT_64K_PAGES;

/// Map the [`USER_MAP_GROUP_PAGES`] pages from the 64 KiB-aligned `virt` to
/// the contiguous frames from the 64 KiB-aligned `phys`, all with `flags`,
/// as one NAPOT group, in one descent that draws intermediate page-table
/// frames from `aso`'s pool: `true` once mapped, `false`, with no leaf
/// written, when a page of the window is already mapped or no page-table
/// frame is left ([`install_napot_group`]). The leaves record `grant`.
///
/// # Safety
/// As [`map_user_page_pooled`], with `pt_lock` held; `virt` and `phys`
/// are 64 KiB-aligned.
#[cfg(not(test))]
pub unsafe fn map_user_group_pooled(
    root_virt: u64,
    virt: u64,
    phys: u64,
    flags: crate::mm::paging::PageFlags,
    grant: LeafGrant,
    aso: &crate::cap::object::AddressSpaceObject,
) -> bool
{
    use crate::mm::paging::phys_to_virt;

    debug_assert!((virt | phys).is_multiple_of(NAPOT_64K_BYTES));
    let top = root_level();
    // Same kernel-half guard as map_user_page.
    debug_assert!(vpn_index(top, virt) < 256);
    // SAFETY: as in map_user_page_pooled.
    let Ok(l0) = (unsafe {
        descend_alloc(root_virt, virt, top, 0, |e| {
            rv_walk_or_alloc_pooled(e, aso).map(phys_to_virt)
        })
    })
    else
    {
        return false;
    };
    let mut leaf = PageTableEntry::new_page(phys, flags);
    leaf.0 |= USER | super::encoding::grant_bits(grant);
    install_napot_group(l0, virt, leaf.0)
}

/// Pooled equivalent of [`rv_walk_or_alloc`]: pulls a freshly-zeroed PT
/// frame from the AS's growth pool when an entry is absent, and demotes a
/// user megapage to the table of its 4 KiB leaves ([`demote_large_leaf`]),
/// the only leaf above level 0 the user path makes. Runs under `pt_lock`
/// ([`map_user_page_pooled`]'s contract).
#[cfg(not(test))]
fn rv_walk_or_alloc_pooled(
    entry: &mut PageTableEntry,
    aso: &crate::cap::object::AddressSpaceObject,
) -> Result<u64, PagingError>
{
    if entry.is_present()
    {
        if entry.0 & LEAF_BITS == 0
        {
            return Ok(entry.phys_addr());
        }
        // SAFETY: pt_lock is held (map_user_page_pooled's contract); the entry
        // is a level-1 entry of aso's table holding a user megapage.
        return unsafe { demote_large_leaf(entry, aso) }.ok_or(PagingError::OutOfFrames);
    }

    let frame_pa = aso.alloc_pt_page().ok_or(PagingError::OutOfFrames)?;
    let mut table_pte = PageTableEntry::new_table(frame_pa);
    table_pte.0 |= POOLED_TABLE;
    *entry = table_pte;
    Ok(frame_pa)
}

/// Replace the user megapage in the level-1 entry `slot` with a table of the
/// 512 4 KiB leaves it stands for, as 32 NAPOT groups
/// ([`large_leaf_napot_member`]), and return that table's physical address;
/// `None`, changing nothing, when no frame is to be had.
///
/// The table is built in a frame of `aso`'s demotion stack, which holds one
/// for each megapage, so a demotion does not allocate; an empty stack, which
/// that invariant excludes, falls back to the growth pool. The entries are
/// written before the one swap that links them, so every page of the window
/// stays mapped throughout. The swap returns the leaf with the A and D a hart
/// or the fault path set since it was read, and those are added to every
/// entry. No fence: a hart may still cache the megapage, which maps each page
/// as its entry now does, and the change that follows the demotion fences its
/// own page, which drops any cached translation of that page, the megapage's
/// included (RISC-V Privileged Spec § 10.2.1, `SFENCE.VMA` with `rs1` set).
///
/// # Safety
/// The caller holds the address space's `pt_lock`; `slot` is a level-1
/// entry of the page table `aso` wraps and holds a user megapage
/// ([`is_user_large_leaf`]).
#[cfg(not(test))]
unsafe fn demote_large_leaf(
    slot: &mut PageTableEntry,
    aso: &crate::cap::object::AddressSpaceObject,
) -> Option<u64>
{
    use crate::mm::paging::phys_to_virt;

    debug_assert!(is_user_large_leaf(*slot));
    // SAFETY: pt_lock is held (caller's contract).
    let popped = unsafe { aso.pop_demotion_table() };
    debug_assert!(popped.is_some(), "a megapage without its demotion frame");
    let table_pa = popped.or_else(|| aso.alloc_pt_page())?;
    // SAFETY: the frame is this space's, off every list, and no entry names
    // it, so this is its only reference; the direct map reaches it.
    let table = unsafe { table_at(phys_to_virt(table_pa)) };
    let word = leaf_word(slot);
    let leaf = word.load(Ordering::Relaxed);
    for (offset, e) in (0u64..).step_by(4096).zip(table.iter_mut())
    {
        *e = PageTableEntry(large_leaf_napot_member(leaf, offset));
    }
    // The entries are written before the level-1 entry names the table, so
    // a walk through the new entry finds them.
    core::sync::atomic::fence(Ordering::Release);
    let mut link = PageTableEntry::new_table(table_pa);
    link.0 |= POOLED_TABLE;
    let last = word.swap(link.0, Ordering::Relaxed);
    let late = last & !leaf & MEMBER_OWN;
    if late != 0
    {
        for e in table.iter_mut()
        {
            leaf_word(e).fetch_or(late, Ordering::Relaxed);
        }
    }
    Some(table_pa)
}

/// The level-0 table that holds `virt`'s 4 KiB leaf in the user page table
/// at `root_virt`, demoting the megapage that maps `virt` first
/// ([`demote_large_leaf`]); `None` when no table or megapage covers `virt`,
/// or the demotion finds no frame.
///
/// # Safety
/// `root_virt` must be the direct-map VA of a valid user root frame, `aso`
/// must wrap that page table, and the caller must hold its `pt_lock`.
#[cfg(not(test))]
unsafe fn user_leaf_table(
    root_virt: u64,
    virt: u64,
    aso: &crate::cap::object::AddressSpaceObject,
) -> Option<&'static mut [PageTableEntry; 512]>
{
    use crate::mm::paging::phys_to_virt;

    // SAFETY: root_virt is a valid user root whose reachable child frames are
    // live PT frames (caller's contract).
    let l1 = unsafe { descend_existing(root_virt, virt, root_level(), 1, phys_to_virt) }?;
    let slot = entry_mut(l1, 1, virt)?;
    let table_pa = if is_user_large_leaf(*slot)
    {
        // SAFETY: pt_lock is held and aso wraps this table (caller's
        // contract); the slot holds a user megapage.
        unsafe { demote_large_leaf(slot, aso) }?
    }
    else if slot.is_present() && slot.0 & LEAF_BITS == 0
    {
        slot.phys_addr()
    }
    else
    {
        return None;
    };
    // SAFETY: the entry names a live leaf table, reached through the direct
    // map.
    Some(unsafe { table_at(phys_to_virt(table_pa)) })
}

/// Make the 2 MiB window at `window` of the user page table at `root_virt`
/// one megapage when its 512 leaves are one translation ([`large_leaf_of`])
/// and its leaf table came from the space's own pool ([`POOLED_TABLE`]),
/// returning the replaced table's physical address; `None`, changing
/// nothing, otherwise. A window filled in VA order, or in reverse, completes at
/// its last or first slot, so those two are read before the rest.
///
/// One store replaces the table pointer with a leaf that maps every page as
/// the table's entry does, so the window stays mapped throughout. The caller
/// then fences the space's translations on every hart that runs it with
/// `rs1 = x0`, which drops the cached non-leaf entries too, and only then
/// calls [`finish_user_promotion`], all under the same `pt_lock` hold.
///
/// # Safety
/// `root_virt` must be the direct-map VA of a valid user root frame, the
/// caller must hold the address space's `pt_lock` with preemption disabled,
/// and `window` must be a 2 MiB-aligned address of the user half.
#[cfg(not(test))]
pub unsafe fn promote_user_window(root_virt: u64, window: u64) -> Option<u64>
{
    use crate::mm::paging::phys_to_virt;

    debug_assert_eq!(window & (LARGE_LEAF_BYTES - 1), 0);
    // SAFETY: root_virt is a valid user root whose reachable child frames are
    // live PT frames (caller's contract).
    let l1 = unsafe { descend_existing(root_virt, window, root_level(), 1, phys_to_virt) }?;
    let slot = entry_mut(l1, 1, window)?;
    let pointer = *slot;
    if !pointer.is_present() || pointer.0 & LEAF_BITS != 0 || pointer.0 & POOLED_TABLE == 0
    {
        return None;
    }
    // SAFETY: a present table entry names a live leaf table.
    let table = unsafe { table_at(phys_to_virt(pointer.phys_addr())) };
    let ends_valid = [0, LARGE_LEAF_PAGES - 1]
        .iter()
        .all(|&i| table.get(i).is_some_and(|e| e.is_present()));
    if !ends_valid
    {
        return None;
    }
    let leaf = large_leaf_of(|i| {
        table
            .get_mut(i)
            .map_or(0, |e| leaf_word(e).load(Ordering::Relaxed))
    })?;
    leaf_word(slot).store(leaf, Ordering::Relaxed);
    Some(pointer.phys_addr())
}

/// Close the promotion of the window at `window` that
/// [`promote_user_window`] began, once every hart that runs the space has
/// fenced its translations: add to the megapage the A and D a hart or the
/// fault path set in the replaced table `old_table` before that fence, then
/// push `old_table` onto `aso`'s demotion stack. No hart walks the table
/// after the fence (a lock-free fault-path walk holds off the fence's
/// acknowledgement until it ends), so its bits are final and its first word
/// may take the stack's link.
///
/// # Safety
/// As [`promote_user_window`], under the same `pt_lock` hold, after the
/// fence; `old_table` is what it returned for `window`, and `aso` wraps the
/// page table.
#[cfg(not(test))]
pub unsafe fn finish_user_promotion(
    root_virt: u64,
    window: u64,
    old_table: u64,
    aso: &crate::cap::object::AddressSpaceObject,
)
{
    use crate::mm::paging::phys_to_virt;

    // SAFETY: the replaced table is a live frame no entry names any more.
    let table = unsafe { table_at(phys_to_virt(old_table)) };
    let bits = table
        .iter_mut()
        .fold(0, |bits, e| bits | leaf_word(e).load(Ordering::Relaxed));
    // SAFETY: as for promote_user_window (caller's contract).
    let l1 = unsafe { descend_existing(root_virt, window, root_level(), 1, phys_to_virt) };
    if let Some(slot) = l1.and_then(|l1| entry_mut(l1, 1, window))
        && is_user_large_leaf(*slot)
    {
        leaf_word(slot).fetch_or(bits & MEMBER_OWN, Ordering::Relaxed);
    }
    // SAFETY: pt_lock is held; the frame came from aso's pool and no hart
    // walks it any more (caller's contract).
    unsafe { aso.push_demotion_table(old_table) };
}

/// Whether a per-VA invalidation ([`flush_page`], [`inval_page`]) also drops the
/// cached non-leaf entries that name a freed intermediate table. False on
/// RISC-V: an `sfence.vma`/`sinval.vma` with `rs1 != x0` is only required to
/// invalidate leaf entries for that address, so freeing a table frame needs an
/// `rs1 = x0` fence.
pub const VA_INVAL_DROPS_TABLE_CACHES: bool = false;

/// Flush the TLB entry for a single virtual address using `sfence.vma addr`.
///
/// # Safety
/// Must execute in S-mode or higher. `virt` need not be mapped.
#[cfg(not(test))]
pub unsafe fn flush_page(virt: u64)
{
    // SAFETY: sfence.vma flushes TLB for single VA; RISC-V S-mode architecture primitive;
    // safe for any virtual address (mapped or unmapped).
    unsafe {
        core::arch::asm!(
            "sfence.vma {}, zero",
            in(reg) virt,
            options(nostack),
        );
    }
}

// ── Tagged (ASID) invalidation ────────────────────────────────────────────────
// `sfence.vma` with a non-zero ASID operand invalidates only that ASID's
// translations, independent of the ASID currently loaded in `satp`. Used by the
// tagged-TLB path for per-VA remote shootdown and whole-tag flush.

/// Invalidate the TLB entry for `virt` tagged with ASID `tag` on the current
/// hart (`sfence.vma virt, asid`), regardless of the ASID in `satp`.
///
/// # Safety
/// Must execute in S-mode. `virt` need not be mapped.
#[cfg(not(test))]
pub unsafe fn flush_page_tagged(virt: u64, tag: u16)
{
    // SAFETY: sfence.vma with a VA and a non-zero ASID invalidates that leaf
    // within that ASID; S-mode primitive, safe for any VA.
    unsafe {
        core::arch::asm!(
            "sfence.vma {va}, {asid}",
            va = in(reg) virt,
            asid = in(reg) u64::from(tag),
            options(nostack),
        );
    }
}

/// Invalidate all entries tagged with ASID `tag` on the current hart
/// (`sfence.vma zero, asid`). Used when an ASID is (re)assigned to a new address
/// space or when a switched-away space accrued unmaps while this hart was
/// elsewhere.
///
/// # Safety
/// Must execute in S-mode.
#[cfg(not(test))]
pub unsafe fn flush_tag(tag: u16)
{
    // SAFETY: sfence.vma with x0 VA and a non-zero ASID invalidates all leaves
    // within that ASID; S-mode primitive.
    unsafe {
        core::arch::asm!(
            "sfence.vma zero, {asid}",
            asid = in(reg) u64::from(tag),
            options(nostack),
        );
    }
}

// ── Batched invalidation (Svinval) ────────────────────────────────────────────
// The Svinval sequence `sfence.w.inval; sinval.vma …; sfence.inval.ir` is
// architecturally equivalent to issuing `sfence.vma` for each address at the
// bracket's position, but lets many per-VA invalidations share the two fence
// ends. The single-VA primitives above deliberately stay `sfence.vma` — for
// one address a bracket is three instructions instead of one. Svinval is
// asserted at boot by `verify_paging_extensions`.

/// Open a batched-invalidation window: order this hart's prior stores
/// (the PTE rewrites) before the `sinval.vma` invalidations that follow.
///
/// # Safety
/// Must execute in S-mode. Every `inval_page` / `inval_page_tagged` issued
/// after this call must be followed by [`inval_batch_end`] before the
/// invalidation is relied upon.
#[cfg(not(test))]
pub unsafe fn inval_batch_begin()
{
    // SAFETY: sfence.w.inval is an S-mode Svinval fence; no registers
    // clobbered, no memory operands.
    unsafe {
        core::arch::asm!("sfence.w.inval", options(nostack, preserves_flags));
    }
}

/// Invalidate `virt` across all ASIDs inside an open batch window
/// (`sinval.vma virt, zero`).
///
/// # Safety
/// Must execute in S-mode, between [`inval_batch_begin`] and
/// [`inval_batch_end`]. `virt` need not be mapped.
#[cfg(not(test))]
pub unsafe fn inval_page(virt: u64)
{
    // SAFETY: sinval.vma mirrors sfence.vma operand semantics (VA in rs1,
    // x0 rs2 = all ASIDs) but only queues the invalidation; the caller's
    // bracket fences complete it. Safe for any VA in S-mode.
    unsafe {
        core::arch::asm!(
            "sinval.vma {va}, zero",
            va = in(reg) virt,
            options(nostack),
        );
    }
}

/// Invalidate `virt` within ASID `tag` inside an open batch window
/// (`sinval.vma virt, asid`).
///
/// # Safety
/// Must execute in S-mode, between [`inval_batch_begin`] and
/// [`inval_batch_end`]. A non-zero `tag` requires tagging enabled.
#[cfg(not(test))]
pub unsafe fn inval_page_tagged(virt: u64, tag: u16)
{
    // SAFETY: sinval.vma with VA and non-zero ASID queues invalidation of
    // that leaf within that ASID; bracketed by the caller's fences.
    unsafe {
        core::arch::asm!(
            "sinval.vma {va}, {asid}",
            va = in(reg) virt,
            asid = in(reg) u64::from(tag),
            options(nostack),
        );
    }
}

/// Close a batched-invalidation window: order the queued `sinval.vma`
/// invalidations before this hart's subsequent implicit references. The
/// batch's invalidations are architecturally complete when this returns.
///
/// # Safety
/// Must execute in S-mode, paired with a preceding [`inval_batch_begin`].
#[cfg(not(test))]
pub unsafe fn inval_batch_end()
{
    // SAFETY: sfence.inval.ir is an S-mode Svinval fence; no registers
    // clobbered, no memory operands.
    unsafe {
        core::arch::asm!("sfence.inval.ir", options(nostack, preserves_flags));
    }
}

/// Remove a single user-space mapping at `virt` from the page table rooted
/// at `root_virt`.
///
/// Walks from the root to the leaf level, demoting a megapage that maps
/// `virt` first ([`demote_large_leaf`]). If any intermediate level is not
/// present, returns immediately (nothing to unmap). On reaching the leaf,
/// zeros the PTE and calls `flush_page`.
///
/// # Safety
/// `root_virt` must be the direct-map virtual address of a valid 4 KiB user
/// root frame, `aso` must wrap that page table, and the caller must hold its
/// `pt_lock`. Does not allocate: a demotion takes its frame from `aso`'s
/// demotion stack.
#[cfg(not(test))]
pub unsafe fn unmap_user_page(
    root_virt: u64,
    virt: u64,
    aso: &crate::cap::object::AddressSpaceObject,
)
{
    // SAFETY: the caller's contract.
    let Some(l0) = (unsafe { user_leaf_table(root_virt, virt, aso) })
    else
    {
        return;
    };
    // Demote-first (core/kernel/docs/memory-internals.md § NAPOT Contiguity (RISC-V)).
    if is_napot(l0, virt)
    {
        demote_napot_64k(l0, virt);
    }
    if let Some(slot) = entry_mut(l0, 0, virt)
    {
        *slot = PageTableEntry(0);
    }

    // SAFETY: virt may now be unmapped; flush_page is safe for any VA (and
    // kills any cached 64 KiB entry covering it).
    unsafe { flush_page(virt) };
}

/// `true` if no entry in `table` is present (all 512 slots clear).
#[cfg(not(test))]
fn table_is_empty(table: &[PageTableEntry; 512]) -> bool
{
    table.iter().all(|e| !e.is_present())
}

/// Unmap every 4 KiB leaf in `[virt_base, virt_base + page_count*4 KiB)` and,
/// with [`EmptyTables::Reclaim`], reclaim each intermediate table the cleared span leaves
/// empty back to `aso`'s page-table growth pool. Returns the number of
/// non-root table frames freed.
/// Passes the frame of each present leaf it clears to `on_leaf`, in VA order,
/// after the clear.
///
/// Walks from the root to the leaf level over the span, clearing in-range
/// leaf PTEs and passing over an absent table at any level whole, so an
/// unmapped stretch costs one entry read per table it would have held. With
/// [`EmptyTables::Keep`] (`SYS_MEM_UNMAP` with flags 0) every table stays. With
/// `Reclaim`, a table is freed only when it is fully empty afterwards **and**
/// its parent entry carries [`POOLED_TABLE`] (the frame came from `aso`'s
/// pool) — emptiness, not span-containment, is the gate, so a boundary table
/// shared with a live neighbour (or the guard-page table whose first slot
/// sits just outside the span) is reclaimed exactly when its last live entry
/// clears.
/// With `Reclaim`, a user megapage whose window lies wholly in the span is
/// cleared whole: its 512 frames go to `on_leaf`, and the demotion-stack frame
/// it holds is freed to the pool, as the emptied leaf table of the 4 KiB path
/// would be. One the span cuts, and every one under `Keep`, is demoted first
/// ([`demote_large_leaf`]), so its leaf table stays linked under `Keep`
/// ([`EmptyTables::clears_large_leaf_whole`]). The root frame is never freed.
///
/// Issues no TLB flush: the caller (`AddressSpace::unmap_piece`, for one
/// 2 MiB piece of a `SYS_MEM_UNMAP` span) performs one invalidation for the span
/// it passes, plus one span invalidation
/// each time the cleared frames overflow the frame-map release batch (its
/// leaf callback's drain), and holds `pt_lock` across them, so a freed frame
/// cannot be popped and reused before the closing invalidation completes.
/// When this returns a non-zero count, that closing invalidation must be a
/// full `rs1 = x0` fence on every hart (`flush_tlb_all` locally, the
/// full-flush shootdown remotely): a per-VA `sfence.vma` or `sinval.vma`
/// invalidates only leaf translations for that VA, so cached non-leaf entries
/// pointing at a freed table survive it. The batched per-page window (up to
/// `RANGE_FLUSH_CEILING_PAGES`) suffices only for a span that freed no table.
///
/// # Safety
/// `root_virt` must be the direct-map VA of a valid 4 KiB root frame, `aso`
/// must wrap that page table, and the caller must hold the address space's
/// `pt_lock`. `[virt_base, virt_base + page_count*4 KiB)` must lie in the user
/// half.
#[cfg(not(test))]
pub unsafe fn unmap_user_region_pooled(
    root_virt: u64,
    virt_base: u64,
    page_count: usize,
    aso: &crate::cap::object::AddressSpaceObject,
    tables: EmptyTables,
    on_leaf: &mut impl FnMut(u64),
) -> usize
{
    use crate::mm::PAGE_SIZE;

    let top = root_level();
    // The caller's span lies in the user half, so neither operation saturates.
    let virt_end = virt_base.saturating_add((page_count as u64).saturating_mul(PAGE_SIZE as u64));
    let mut freed = 0usize;

    // SAFETY: root_virt is the direct-map VA of a valid root (caller's
    // contract); unmap_span's contract is met by the same guarantees.
    let root = unsafe { table_at(root_virt) };
    // SAFETY: root is a live table at the root level; aso wraps this page
    // table and the caller holds its pt_lock (caller's contract).
    unsafe {
        unmap_span(
            root,
            top,
            virt_base..virt_end,
            aso,
            tables,
            &mut freed,
            on_leaf,
        );
    };
    freed
}

/// Clear every in-range leaf PTE of `[lo, hi)` under `table` (a table at
/// `level`), then, with [`EmptyTables::Reclaim`], free each child table the clear left
/// empty — gated on emptiness and the parent entry's [`POOLED_TABLE`] bit as
/// documented on [`unmap_user_region_pooled`]. The frame holding `table` itself is left to
/// the caller (the root call's frame is never freed). Bounded recursion:
/// `level <= 4`.
///
/// # Safety
/// `table` must be a live table at `level` whose reachable child frames are
/// live; `aso` must wrap the containing page table; the caller must hold its
/// `pt_lock`.
#[cfg(not(test))]
unsafe fn unmap_span(
    table: &mut [PageTableEntry; 512],
    level: usize,
    span: core::ops::Range<u64>,
    aso: &crate::cap::object::AddressSpaceObject,
    tables: EmptyTables,
    freed: &mut usize,
    on_leaf: &mut impl FnMut(u64),
)
{
    use crate::mm::PAGE_SIZE;
    use crate::mm::paging::phys_to_virt;

    let core::ops::Range { start: lo, end: hi } = span;

    let Some(child_level) = level.checked_sub(1)
    else
    {
        // Level 0: clear the span's leaves.
        for va in (lo..hi).step_by(PAGE_SIZE)
        {
            let Some(leaf) = entry(table, 0, va)
            else
            {
                continue;
            };
            // Demote-first: a span edge can cut through a NAPOT group
            // (core/kernel/docs/memory-internals.md § NAPOT Contiguity (RISC-V)).
            if leaf.0 & NAPOT != 0
            {
                demote_napot_64k(table, va);
            }
            if let Some(slot) = entry_mut(table, 0, va)
            {
                *slot = PageTableEntry(0);
            }
            if leaf.is_present()
            {
                on_leaf(leaf_phys(leaf, va));
            }
        }
        return;
    };

    let mut va = lo;
    while va < hi
    {
        let entry_end = hi.min(next_level_boundary(level, va));
        if let Some(slot) = entry_mut(table, level, va)
            && level == 1
            && is_user_large_leaf(*slot)
        {
            if tables.clears_large_leaf_whole(va, entry_end, LARGE_LEAF_BYTES)
            {
                // SAFETY: pt_lock is held (this call's contract).
                unsafe { unmap_large_leaf(slot, va, aso, freed, on_leaf) };
                va = entry_end;
                continue;
            }
            // SAFETY: pt_lock is held and aso wraps this table (this call's
            // contract); the slot holds a user megapage. A failure, which the
            // demotion stack excludes, leaves the window mapped and is passed
            // over below as a leaf.
            let _ = unsafe { demote_large_leaf(slot, aso) };
        }
        if let Some(slot) = entry_mut(table, level, va)
            && slot.is_present()
            && slot.0 & LEAF_BITS == 0
        {
            let e = *slot;
            let child_pa = e.phys_addr();
            // SAFETY: present non-leaf entry points at a live child table.
            let child = unsafe { table_at(phys_to_virt(child_pa)) };
            // SAFETY: child is a live table at child_level; same aso/pt_lock
            // guarantees as this call.
            unsafe {
                unmap_span(
                    child,
                    child_level,
                    va..entry_end,
                    aso,
                    tables,
                    freed,
                    on_leaf,
                );
            };
            if tables == EmptyTables::Reclaim && table_is_empty(child) && e.0 & POOLED_TABLE != 0
            {
                *slot = PageTableEntry(0);
                // SAFETY: child is empty and unlinked above; frame came from
                // this aso's pool (POOLED_TABLE).
                unsafe { aso.free_pt_page(child_pa) };
                // Bounded by the table frames of the address space.
                *freed = freed.saturating_add(1);
            }
        }
        va = entry_end;
    }
}

/// Clear the user megapage in the level-1 entry `slot`, the leaf of the window
/// at `window`, pass its 512 frames to `on_leaf` in VA order, and free the
/// frame the demotion stack holds for it to the pool, counting it in `freed`:
/// the leaf table a 4 KiB unmap of the whole window would have emptied and
/// freed.
///
/// # Safety
/// The caller holds the address space's `pt_lock`; `slot` is a level-1 entry
/// of the page table `aso` wraps and holds a user megapage.
#[cfg(not(test))]
unsafe fn unmap_large_leaf(
    slot: &mut PageTableEntry,
    window: u64,
    aso: &crate::cap::object::AddressSpaceObject,
    freed: &mut usize,
    on_leaf: &mut impl FnMut(u64),
)
{
    use crate::mm::PAGE_SIZE;

    let leaf = leaf_word(slot).swap(0, Ordering::Relaxed);
    for page in (window..window.wrapping_add(LARGE_LEAF_BYTES)).step_by(PAGE_SIZE)
    {
        on_leaf(large_leaf_frame(leaf, page));
    }
    // SAFETY: pt_lock is held (caller's contract).
    let held = unsafe { aso.pop_demotion_table() };
    debug_assert!(held.is_some(), "a megapage without its demotion frame");
    if let Some(frame) = held
    {
        // SAFETY: the frame came from aso's pool and is on no list and in no
        // table; pt_lock is held, so it is reused only after the caller's
        // closing fence.
        unsafe { aso.free_pt_page(frame) };
        // Bounded by the table frames of the address space.
        *freed = freed.saturating_add(1);
    }
}

/// Pass the frame of every present 4 KiB leaf below `user_va_top()` in the
/// page table rooted at `root_virt` to `on_leaf`, changing nothing. A user
/// megapage passes its 512 frames, after an `on_table` call of its own, as
/// the leaf table it stands for would. A NAPOT member reports its own page's
/// frame.
///
/// Drives the frame-map release of an address space's teardown
/// (`AddressSpace::release_mapped_frames`). `on_table` runs before each
/// table's entries are read, the root's included, so the caller counts the
/// walk's work in tables and may open an interrupt window there.
///
/// # Safety
/// `root_virt` must be the direct-map VA of a valid 4 KiB root frame whose
/// tables no other hart modifies during the walk.
#[cfg(not(test))]
pub unsafe fn for_each_user_leaf(
    root_virt: u64,
    on_table: &mut impl FnMut(),
    on_leaf: &mut impl FnMut(u64),
)
{
    // SAFETY: root_virt is the direct-map VA of a valid root (caller's contract).
    let root = unsafe { table_at(root_virt) };
    // SAFETY: root is a live table at the root level, unmodified meanwhile.
    unsafe {
        walk_leaves(
            root,
            root_level(),
            0,
            crate::mm::user_va_top(),
            on_table,
            on_leaf,
        );
    };
}

/// Pass the frame of every present leaf of `[lo, hi)` under `table` (a table
/// at `level`) to `on_leaf`, running `on_table` before each table's entries
/// are read, `table`'s first. Bounded recursion: `level <= 4`.
///
/// # Safety
/// `table` must be a live table at `level` whose reachable child frames are
/// live and unmodified during the walk.
#[cfg(not(test))]
unsafe fn walk_leaves(
    table: &[PageTableEntry; 512],
    level: usize,
    lo: u64,
    hi: u64,
    on_table: &mut impl FnMut(),
    on_leaf: &mut impl FnMut(u64),
)
{
    use crate::mm::PAGE_SIZE;
    use crate::mm::paging::phys_to_virt;

    on_table();
    let Some(child_level) = level.checked_sub(1)
    else
    {
        // Level 0: report the span's present leaves.
        for va in (lo..hi).step_by(PAGE_SIZE)
        {
            if let Some(e) = entry(table, 0, va)
                && e.is_present()
            {
                on_leaf(leaf_phys(e, va));
            }
        }
        return;
    };

    let mut va = lo;
    while va < hi
    {
        let entry_end = hi.min(next_level_boundary(level, va));
        if let Some(e) = entry(table, level, va)
            && e.is_present()
        {
            if e.0 & LEAF_BITS == 0
            {
                // SAFETY: a present non-leaf entry points at a live child table.
                let child = unsafe { table_at(phys_to_virt(e.phys_addr())) };
                // SAFETY: child is a live table at child_level (this call's contract).
                unsafe { walk_leaves(child, child_level, va, entry_end, on_table, on_leaf) };
            }
            else if level == 1 && is_user_large_leaf(e)
            {
                on_table();
                for page in (va..entry_end).step_by(PAGE_SIZE)
                {
                    on_leaf(large_leaf_frame(e.0, page));
                }
            }
        }
        va = entry_end;
    }
}

// ── Accessed-bit harvest ──────────────────────────────────────────────────────

/// The leaf `slot` as an atomic word. The A and D bits of a user leaf change
/// under three writers that do not share a lock: the hart itself (under
/// Svadu), the lock-free fault path ([`user_fault_is_spurious`]), and a
/// harvest under `pt_lock`, so each of them updates the word atomically and
/// none loses another's bit.
fn leaf_word(slot: &mut PageTableEntry) -> &AtomicU64
{
    // SAFETY: `PageTableEntry` is `repr(transparent)` over `u64`, so `slot` is
    // a valid, 8-byte-aligned `u64` for the borrow's lifetime, and every
    // concurrent access to a leaf's A and D bits is atomic (see above).
    unsafe { AtomicU64::from_ptr(core::ptr::from_mut(slot).cast::<u64>()) }
}

/// Pass the VA of each present 4 KiB leaf of
/// `[virt_base, virt_base + page_count * 4 KiB)`, in the page table rooted at
/// `root_virt`, whose accessed bit (A) is set to `on_accessed`, in VA order.
/// A member of a NAPOT group reads accessed when any member of its group has
/// A set ([`napot_group_accessed`]): a hart may set A on whichever alias it
/// read, so a page's own slot does not say whether that page was accessed.
/// A page of a megapage reads the megapage's A, for the same reason.
/// Changes no leaf.
///
/// # Safety
/// `root_virt` must be the direct-map VA of a valid 4 KiB user root frame, the
/// caller must hold the address space's `pt_lock`, and the span must lie in
/// the user half.
#[cfg(not(test))]
pub unsafe fn read_user_accessed(
    root_virt: u64,
    virt_base: u64,
    page_count: usize,
    on_accessed: &mut impl FnMut(u64),
)
{
    use crate::mm::PAGE_SIZE;

    // SAFETY: root_virt is the direct-map VA of a valid root, and pt_lock is
    // held (caller's contract).
    unsafe {
        for_each_leaf_slot(
            root_virt,
            virt_base,
            page_count,
            on_accessed,
            &mut (
                |on_accessed: &mut _, l0, va| {
                    let Some(slot) = entry_mut(l0, 0, va)
                    else
                    {
                        return;
                    };
                    let word = leaf_word(slot).load(Ordering::Relaxed);
                    // One test decides a present leaf that is not a NAPOT member.
                    let accessed = match word & (VALID | ACCESSED | NAPOT)
                    {
                        w if w == VALID | ACCESSED => true,
                        w if w & (VALID | NAPOT) == VALID | NAPOT => napot_group_accessed(l0, va),
                        _ => false,
                    };
                    if accessed
                    {
                        on_accessed(va);
                    }
                },
                |on_accessed: &mut _, slot, lo, hi| {
                    if leaf_word(slot).load(Ordering::Relaxed) & ACCESSED != 0
                    {
                        for va in (lo..hi).step_by(PAGE_SIZE)
                        {
                            on_accessed(va);
                        }
                    }
                    false
                },
            ),
        );
    }
}

/// Clear the accessed bit (A) of each present 4 KiB leaf of
/// `[virt_base, virt_base + page_count * 4 KiB)` whose VA `reported` names
/// (the pages a [`read_user_accessed`] found accessed). A page unmapped since
/// is skipped. Returns whether a megapage was split.
///
/// A NAPOT member is cleared in place, without demoting its group: A is a
/// member's own bit ([`MEMBER_OWN`]). A group is cleared only when the span
/// covers it whole and `reported` names every page of it
/// ([`napot_group_clearable`]): a hart may have recorded an access to a page
/// outside the span, or to one the read did not report (a group promoted
/// since), on an alias that would be cleared, so the group keeps reading
/// accessed instead, an over-report and never an under-report
/// ([memory-internals.md](../../../docs/memory-internals.md) § Accessed Bits).
/// A megapage follows the same rule over its whole window. With `split`, the
/// address space's object, a megapage with A set and a reported page in the
/// span is demoted instead ([`demote_large_leaf`]), each of its leaves
/// holding the megapage's A, and the reported pages are cleared as the NAPOT
/// members they now are; the caller then fences the space's translations on
/// every hart that runs it, so that no hart completes an access through the
/// megapage without setting A in the page's own leaf.
///
/// Flushes no TLB otherwise: a hart that still caches the leaf with A set
/// completes accesses without setting it again, so the next harvest
/// under-reports that page (the same section).
///
/// # Safety
/// As [`read_user_accessed`]; `split`, when given, wraps the page table.
#[cfg(not(test))]
pub unsafe fn clear_user_accessed(
    root_virt: u64,
    virt_base: u64,
    page_count: usize,
    reported: &impl Fn(u64) -> bool,
    split: Option<&crate::cap::object::AddressSpaceObject>,
) -> bool
{
    use crate::mm::PAGE_SIZE;

    let virt_end = virt_base.saturating_add((page_count as u64).saturating_mul(PAGE_SIZE as u64));
    // The last group judged, by its first VA, and whether it may be cleared.
    let mut judged: Option<(u64, bool)> = None;
    let mut demoted = false;
    let mut visit = (
        |(): &mut (), l0: &mut [PageTableEntry; 512], va: u64| {
            let Some(slot) = entry_mut(l0, 0, va)
            else
            {
                return;
            };
            let word = leaf_word(slot).load(Ordering::Relaxed);
            if word & VALID == 0 || !reported(va)
            {
                return;
            }
            if word & NAPOT != 0
            {
                // A NAPOT member: its group is cleared whole or not at all.
                let start = va & !(NAPOT_64K_BYTES - 1);
                let clearable = match judged
                {
                    Some((group, clearable)) if group == start => clearable,
                    _ => napot_group_clearable(va, virt_base, virt_end, reported),
                };
                judged = Some((start, clearable));
                if !clearable
                {
                    return;
                }
            }
            leaf_word(slot).fetch_and(!ACCESSED, Ordering::Relaxed);
        },
        |(): &mut (), slot: &mut PageTableEntry, lo: u64, hi: u64| {
            let warm = leaf_word(slot).load(Ordering::Relaxed) & ACCESSED != 0;
            if let Some(aso) = split
                && warm
                && (lo..hi).step_by(PAGE_SIZE).any(reported)
            {
                // SAFETY: pt_lock is held and aso wraps this table (caller's
                // contract); the slot holds a user megapage.
                let split = unsafe { demote_large_leaf(slot, aso) }.is_some();
                demoted |= split;
                return split;
            }
            let whole = lo & (LARGE_LEAF_BYTES - 1) == 0 && hi.wrapping_sub(lo) == LARGE_LEAF_BYTES;
            if whole && (lo..hi).step_by(PAGE_SIZE).all(reported)
            {
                leaf_word(slot).fetch_and(!ACCESSED, Ordering::Relaxed);
            }
            false
        },
    );
    // SAFETY: as for read_user_accessed (caller's contract).
    unsafe { for_each_leaf_slot(root_virt, virt_base, page_count, &mut (), &mut visit) };
    demoted
}

/// Pass each place of `[virt_base, virt_base + page_count * 4 KiB)` a harvest
/// visits to `visit`, with `state`, in VA order, as [`walk_leaf_tables`]
/// does.
///
/// # Safety
/// As [`read_user_accessed`].
#[cfg(not(test))]
unsafe fn for_each_leaf_slot<S>(
    root_virt: u64,
    virt_base: u64,
    page_count: usize,
    state: &mut S,
    visit: &mut (
        impl FnMut(&mut S, &mut [PageTableEntry; 512], u64),
        impl FnMut(&mut S, &mut PageTableEntry, u64, u64) -> bool,
    ),
)
{
    use crate::mm::PAGE_SIZE;

    // The caller's span lies in the user half, so neither operation saturates.
    let virt_end = virt_base.saturating_add((page_count as u64).saturating_mul(PAGE_SIZE as u64));
    // SAFETY: root_virt is the direct-map VA of a valid root (caller's contract).
    let root = unsafe { table_at(root_virt) };
    // SAFETY: root is a live table at the root level; pt_lock is held.
    unsafe {
        walk_leaf_tables(root, root_level(), virt_base, virt_end, state, visit);
    }
}

/// Pass each place of `[lo, hi)` under `table` (a table at `level`) that a
/// harvest visits to `visit`, with `state`, the value its two visitors share:
/// each page VA a present leaf table covers, with that table, to `visit.0`,
/// and each user megapage, as its level-1 entry and the part of `[lo, hi)` it
/// maps, to `visit.1`. When `visit.1` returns `true`, it has demoted the
/// megapage, and the walk goes on through the new leaf table. The page visitor
/// is a closure of its own, as on a walk with no megapages, so that the
/// per-page step, the one a harvest repeats, carries no megapage case. Bounded
/// recursion: `level <= 4`.
///
/// # Safety
/// `table` must be a live table at `level` whose reachable child frames are
/// live; the caller must hold the address space's `pt_lock`.
#[cfg(not(test))]
unsafe fn walk_leaf_tables<S>(
    table: &mut [PageTableEntry; 512],
    level: usize,
    lo: u64,
    hi: u64,
    state: &mut S,
    visit: &mut (
        impl FnMut(&mut S, &mut [PageTableEntry; 512], u64),
        impl FnMut(&mut S, &mut PageTableEntry, u64, u64) -> bool,
    ),
)
{
    use crate::mm::PAGE_SIZE;
    use crate::mm::paging::phys_to_virt;

    let Some(child_level) = level.checked_sub(1)
    else
    {
        for va in (lo..hi).step_by(PAGE_SIZE)
        {
            (visit.0)(state, table, va);
        }
        return;
    };

    let mut va = lo;
    while va < hi
    {
        let entry_end = hi.min(next_level_boundary(level, va));
        if let Some(mut e) = entry(table, level, va)
        {
            if level == 1
                && is_user_large_leaf(e)
                && let Some(slot) = entry_mut(table, level, va)
                && (visit.1)(state, slot, va, entry_end)
            {
                // Demoted: the entry now names the megapage's new leaf table.
                e = *slot;
            }
            if e.is_present() && e.0 & LEAF_BITS == 0
            {
                // SAFETY: a present non-leaf entry points at a live child table.
                let child = unsafe { table_at(phys_to_virt(e.phys_addr())) };
                // SAFETY: child is a live table at child_level (this call's
                // contract).
                unsafe {
                    walk_leaf_tables(child, child_level, va, entry_end, state, visit);
                }
            }
        }
        va = entry_end;
    }
}

// ── Page enumeration ──────────────────────────────────────────────────────────

/// Pass each present 4 KiB user leaf of `[start, hi)`, in the page table
/// rooted at `root_virt`, to `on_leaf` in VA order, as its VA, its frame and
/// its raw bits, examining at most `budget` table entries at any level.
/// `on_leaf` returns whether it took the leaf, and the scan stops at the first
/// it does not take. A page of a user megapage is passed as the 4 KiB leaf it
/// stands for ([`large_leaf_member`]) and counts as one entry, as that leaf
/// would. A NAPOT member reports its own page's frame ([`leaf_phys`]).
///
/// Returns the first VA the scan did not finish: the VA of the leaf `on_leaf`
/// did not take, the start of the span of the entry the budget stopped
/// before (the page, for a page of a megapage), or `hi` once the whole span
/// is scanned.
///
/// # Safety
/// `root_virt` must be the direct-map VA of a valid 4 KiB user root frame, the
/// caller must hold the address space's `pt_lock`, `start` must be
/// page-aligned, and `[start, hi)` must lie in the user half.
#[cfg(not(test))]
pub unsafe fn scan_user_leaves(
    root_virt: u64,
    start: u64,
    hi: u64,
    budget: usize,
    on_leaf: &mut impl FnMut(u64, u64, u64) -> bool,
) -> u64
{
    let mut scan = LeafScan {
        budget,
        to_virt: crate::mm::paging::phys_to_virt,
        on_leaf,
    };
    // SAFETY: root_virt is the direct-map VA of a valid root at the root
    // level, whose tables pt_lock keeps unchanged and every one of which the
    // direct map reaches at phys_to_virt of its frame (caller's contract).
    unsafe { scan.table(root_virt, root_level(), start, hi) }.unwrap_or(hi)
}

/// The state of one [`scan_user_leaves`]: the entries it may still examine,
/// the translation that reaches a table from its frame, and the leaf sink.
struct LeafScan<'a, F, V>
{
    budget: usize,
    to_virt: V,
    on_leaf: &'a mut F,
}

impl<F: FnMut(u64, u64, u64) -> bool, V: Fn(u64) -> u64> LeafScan<'_, F, V>
{
    /// Scan `[lo, hi)` under the table at `table_va`, a table at `level`;
    /// `Some` of the VA the scan stopped at, or `None` once the span is
    /// scanned. Bounded recursion: `level <= 4`.
    ///
    /// # Safety
    /// `table_va` must address a readable 512-entry table at `level`, and
    /// `to_virt` must map the frame of every table a present non-leaf entry
    /// under it names to a readable address of that table, none of which
    /// changes during the scan.
    unsafe fn table(&mut self, table_va: u64, level: usize, lo: u64, hi: u64) -> Option<u64>
    {
        let mut va = lo;
        while va < hi
        {
            let Some(left) = self.budget.checked_sub(1)
            else
            {
                return Some(va);
            };
            self.budget = left;
            // The span's last entry at the top level ends at 2^64, which the
            // boundary wraps to 0; the user half never reaches it.
            let boundary = next_level_boundary(level, va);
            let end = if boundary == 0 { hi } else { hi.min(boundary) };
            // SAFETY: table_va is a readable table (this call's contract); the
            // index is below 512.
            let e = unsafe { read_entry(table_va, vpn_index(level, va)) };
            if level == 1 && is_user_large_leaf(e)
            {
                for page in (va..end).step_by(4096)
                {
                    // Each page costs one entry, as the 4 KiB leaf it stands
                    // for would, so the budget bounds the pages passed.
                    let Some(left) = self.budget.checked_sub(1)
                    else
                    {
                        return Some(page);
                    };
                    self.budget = left;
                    let member = large_leaf_member(e.0, page);
                    if !(self.on_leaf)(page, PageTableEntry(member).phys_addr(), member)
                    {
                        return Some(page);
                    }
                }
            }
            else if let Some(child_level) = level.checked_sub(1)
            {
                if e.is_present() && e.0 & LEAF_BITS == 0
                {
                    let child = (self.to_virt)(e.phys_addr());
                    // SAFETY: a present non-leaf entry names a table at
                    // child_level, readable at `child` (this call's contract).
                    if let Some(stop) = unsafe { self.table(child, child_level, va, end) }
                    {
                        return Some(stop);
                    }
                }
            }
            else if e.is_present() && !(self.on_leaf)(va, leaf_phys(e, va), e.0)
            {
                return Some(va);
            }
            va = end;
        }
        None
    }
}

/// RISC-V counterpart to [`crate::mm::paging::unmap_identity_page`].
///
/// Walks the kernel root from `phys_to_virt(kernel_root_table_pa())` down to the
/// leaf covering `pa` and clears the leaf entry. Bails silently if any
/// intermediate level is absent or is a large leaf (clearing inside one
/// would corrupt unrelated memory). Issues a local `sfence.vma pa, x0`,
/// then broadcasts a TLB shootdown to every other online hart.
///
/// The kernel installs this identity mapping in Phase 3
/// (`crate::mm::paging::init_kernel_page_tables`) so the AP trampoline page can
/// execute the three instructions after `csrw satp` (sfence.vma, mv sp, jr)
/// while PC is still inside the trampoline at its physical address. Once the AP has
/// reached its kernel-VA entry, the mapping is no longer needed.
///
/// Intermediate tables are NOT freed — they may host other low-VA
/// mappings (notably the boot-stack identity mapping installed by
/// `crate::mm::paging::map_boot_stack`, and any future low-PA identity entries).
///
/// # Safety
/// Must execute in S-mode after Phase 3 installed the kernel root. `pa` must be
/// 4 KiB-aligned, and no thread (BSP or AP) may execute code on or reference
/// data inside the page after this returns. The caller must not migrate
/// between harts during the call: the local flush and the `current_cpu()` read
/// that excludes this hart from the shootdown precede the routine's own
/// `preempt_disable()`, which covers only the remote shootdown. The sole
/// caller, the Phase 8 boot path, runs on the BSP before `sched::enter` and
/// cannot migrate.
#[cfg(not(test))]
#[expect(
    clippy::similar_names,
    reason = "root_va and root_pa are a VA/PA pair — the similarity is intentional and follows the \
              pattern used elsewhere in this file"
)]
pub unsafe fn unmap_identity_page(pa: u64)
{
    use crate::mm::paging::{kernel_root_table_pa, phys_to_virt};

    let root_pa = kernel_root_table_pa();
    if root_pa == 0
    {
        return;
    }
    let root_va = phys_to_virt(root_pa);
    let virt = pa; // identity: VA == PA

    // SAFETY: root_va is the direct-map VA of the kernel root installed in
    // Phase 3; table walk is read-only until the leaf clear at the bottom.
    let Some(leaf) = (unsafe { descend_existing(root_va, virt, root_level(), 0, phys_to_virt) })
        .and_then(|l0| entry_mut(l0, 0, virt))
    else
    {
        return;
    };
    *leaf = PageTableEntry(0);

    // Local invalidate, then broadcast to every other online hart. The
    // shootdown routine requires preemption disabled and handles the
    // interrupt window for mutual shootdown itself.
    // SAFETY: sfence.vma is a per-hart architectural primitive; shootdown
    // contract met by acquiring preemption around the broadcast.
    unsafe { flush_page(virt) };

    let cpu_count = crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed) as usize;
    let remote = crate::cpu_mask::MaskSource::Below(cpu_count);
    crate::percpu::preempt_disable();
    // SAFETY: root_pa is the active kernel root; remote names only online harts
    // (the shootdown leaves this one out, and returns at once when it is the
    // only one); preemption disabled around the shootdown. Tag 0: this is a
    // kernel identity mapping torn down at boot, not a tagged user space.
    unsafe { crate::mm::tlb_shootdown::shootdown(root_pa, &remote, virt, 0) };
    crate::percpu::preempt_enable();
}

// ── Direct-map holes ──────────────────────────────────────────────────────────
// A guard page below a kernel stack (`crate::mm::stack_guard`) is a hole in
// the direct map: one 4 KiB entry left invalid. The 2 MiB megapage that maps
// a guard's chunk is first split into a leaf table of the same translation.
// `stack_guard` serialises every edit; a hole's stale translations are
// dropped by a local flush at boot or the guard epoch at a later switch-in,
// and a fill's by its local flush and the guard epoch or the spurious-fault
// retry (core/kernel/docs/memory-internals.md § Kernel Stack Guards).

/// Direct-map flags of a RAM page: read-write, never executable, PMA memory
/// type (`mm::paging::init_kernel_page_tables` maps RAM so).
const DIRECT_RAM: PageFlags = PageFlags {
    readable: true,
    writable: true,
    executable: false,
    cache: crate::mm::paging::CacheMode::WriteBack,
};

/// Leave the direct-map page at `virt` invalid. When a 2 MiB megapage maps
/// it, the megapage is first replaced by a leaf table with the same
/// translation, built in the frame `take_table` returns.
///
/// # Errors
/// - [`PagingError::NotMapped`] when the direct map does not map `virt`.
/// - [`PagingError::OutOfFrames`] when a split is needed and `take_table`
///   returns `None`.
///
/// # Safety
/// `virt` is the direct-map address of a RAM page nothing reaches through the
/// direct map until [`fill_direct_map_page`] restores it. The caller
/// serialises every direct-map edit and makes stale translations of the page
/// harmless before the guard's thread runs: a local flush while only the boot
/// CPU runs, or the guard epoch (`stack_guard::flush_before_run`) after SMP
/// bringup.
#[cfg(not(test))]
pub unsafe fn hole_direct_map_page(
    virt: u64,
    take_table: &mut dyn FnMut() -> Option<u64>,
) -> Result<(), PagingError>
{
    // SAFETY: caller contract.
    unsafe { set_direct_map_leaf(virt, PageTableEntry(0), take_table) }
}

/// Give the direct-map page at `virt`, the RAM page `phys`, the supervisor
/// shadow-stack encoding ([`PageTableEntry::new_shadow_stack_page`]), splitting
/// a 2 MiB megapage as [`hole_direct_map_page`] does. From then on only
/// shadow-stack instructions write it; ordinary loads still read it.
///
/// # Errors
/// As [`hole_direct_map_page`].
///
/// # Safety
/// As [`hole_direct_map_page`], with "nothing reaches it" read as "nothing
/// writes it but its shadow stack" until [`fill_direct_map_page`] restores it.
/// A hart holding a stale writable translation of the page must flush it
/// before it runs on the page as a shadow stack.
#[cfg(not(test))]
pub unsafe fn shadow_direct_map_page(
    virt: u64,
    phys: u64,
    take_table: &mut dyn FnMut() -> Option<u64>,
) -> Result<(), PagingError>
{
    // SAFETY: caller contract.
    unsafe {
        set_direct_map_leaf(
            virt,
            PageTableEntry::new_shadow_stack_page(phys),
            take_table,
        )
    }
}

/// Write `leaf` as the 4 KiB direct-map entry of `virt`, splitting the 2 MiB
/// megapage that maps it first.
///
/// # Errors
/// As [`hole_direct_map_page`].
///
/// # Safety
/// As [`hole_direct_map_page`].
#[cfg(not(test))]
unsafe fn set_direct_map_leaf(
    virt: u64,
    leaf: PageTableEntry,
    take_table: &mut dyn FnMut() -> Option<u64>,
) -> Result<(), PagingError>
{
    use crate::mm::paging::{LARGE_PAGE_SIZE, kernel_root_table_pa, phys_to_virt};

    let root_va = phys_to_virt(kernel_root_table_pa());
    // SAFETY: the kernel root and the tables under it are live table frames
    // reached through the direct map; the caller serialises their edits.
    let l1 = unsafe { descend_existing(root_va, virt, root_level(), 1, phys_to_virt) }
        .ok_or(PagingError::NotMapped)?;
    let slot = entry_mut(l1, 1, virt).ok_or(PagingError::NotMapped)?;
    if !slot.is_present()
    {
        return Err(PagingError::NotMapped);
    }
    if slot.0 & LEAF_BITS != 0
    {
        let table_pa = take_table().ok_or(PagingError::OutOfFrames)?;
        // SAFETY: the frame is the caller's alone, reached through the direct
        // map, and no table names it yet.
        let table = unsafe { table_at(phys_to_virt(table_pa)) };
        crate::mm::paging::fill_split_table(
            table,
            slot.phys_addr() & !(LARGE_PAGE_SIZE - 1),
            |phys| PageTableEntry::new_page(phys, DIRECT_RAM),
        );
        // The entries are written before the level-1 entry names the table,
        // so a walk through it, which reads the table through that entry,
        // finds them.
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        *slot = PageTableEntry::new_table(table_pa);
    }
    // SAFETY: the level-1 entry names a live leaf table (split above, or by
    // an earlier edit).
    let l0 = unsafe { table_at(phys_to_virt(slot.phys_addr())) };
    *entry_mut(l0, 0, virt).ok_or(PagingError::NotMapped)? = leaf;
    Ok(())
}

/// Map the direct-map page at `virt` to `phys` again, closing a hole
/// [`hole_direct_map_page`] left. A hart may have cached the invalid entry
/// ([`CACHES_NOT_PRESENT_ENTRIES`]): the caller flushes this hart, and another
/// hart that kept it either flushes before it runs a thread whose kernel stack
/// the page becomes or takes the spurious-fault retry
/// ([`kernel_fault_is_spurious`]) on its first other use of the page
/// (core/kernel/docs/memory-internals.md § Kernel Stack Guards).
///
/// # Safety
/// `virt` is `direct_map_base() + phys`, holed by [`hole_direct_map_page`];
/// the caller serialises every direct-map edit.
#[cfg(not(test))]
pub unsafe fn fill_direct_map_page(virt: u64, phys: u64)
{
    use crate::mm::paging::{kernel_root_table_pa, phys_to_virt};

    let root_va = phys_to_virt(kernel_root_table_pa());
    // SAFETY: as in hole_direct_map_page; the hole left a leaf table here.
    if let Some(slot) = unsafe { descend_existing(root_va, virt, root_level(), 0, phys_to_virt) }
        .and_then(|l0| entry_mut(l0, 0, virt))
    {
        *slot = PageTableEntry::new_page(phys, DIRECT_RAM);
    }
}

/// Whether the kernel's tables map the direct-map address `virt`.
///
/// # Safety
/// The caller serialises the read against direct-map edits.
#[cfg(not(test))]
pub unsafe fn direct_map_page_present(virt: u64) -> bool
{
    use crate::mm::paging::{kernel_root_table_pa, phys_to_virt};

    let root_va = phys_to_virt(kernel_root_table_pa());
    // SAFETY: as in hole_direct_map_page.
    let Some(l1_entry) =
        (unsafe { descend_existing(root_va, virt, root_level(), 1, phys_to_virt) })
            .and_then(|l1| entry(l1, 1, virt))
    else
    {
        return false;
    };
    if !l1_entry.is_present() || l1_entry.0 & LEAF_BITS != 0
    {
        return l1_entry.is_present();
    }
    // SAFETY: a present non-leaf level-1 entry names a live leaf table.
    let l0 = unsafe { table_at(phys_to_virt(l1_entry.phys_addr())) };
    entry(l0, 0, virt).is_some_and(PageTableEntry::is_present)
}

pub use super::encoding::KernelAccess;

/// Whether an S-mode load or store fault at the kernel address `va` can be
/// stale: the kernel's tables map `va` with a 4 KiB leaf that permits the
/// access. A page fault then met the invalid entry a closed direct-map hole
/// ([`fill_direct_map_page`]) left in this hart's TLB, and resolves on retry
/// after a local `sfence.vma`. A store/AMO access fault may have met a stale
/// shadow-stack entry, which only a hart behind the guard epoch can hold
/// (`stack_guard::flush_if_behind`).
///
/// A megapage leaf is never stale this way (no megapage of the direct map is
/// ever invalid), so only a leaf table is consulted.
///
/// # Safety
/// Must run in S-mode.
#[cfg(not(test))]
pub unsafe fn kernel_fault_is_spurious(va: u64, access: KernelAccess) -> bool
{
    use crate::mm::paging::{kernel_root_table_pa, phys_to_virt};

    let root_pa = kernel_root_table_pa();
    if root_pa == 0 || va >> 63 == 0
    {
        return false;
    }
    // SAFETY: the kernel root and its tables are live frames reached through
    // the direct map; a racing edit at worst makes this read report a stale
    // answer, and a wrong `true` re-faults on retry into the same check.
    let Some(leaf) =
        (unsafe { descend_existing(phys_to_virt(root_pa), va, root_level(), 0, phys_to_virt) })
            .and_then(|l0| entry(l0, 0, va))
    else
    {
        return false;
    };
    super::encoding::kernel_leaf_permits(leaf.0, access)
}

/// Invalidate every translation this hart caches, in every address space
/// (`sfence.vma zero, zero`).
///
/// # Safety
/// Must execute in S-mode.
#[cfg(not(test))]
pub unsafe fn flush_all_contexts()
{
    // SAFETY: S-mode (caller contract).
    unsafe { flush_tlb_all() };
}

/// Whether a hart may cache an invalid entry, so that a page made valid again
/// can fault on a hart that kept it until that hart flushes: true on RISC-V
/// without Svvptc, which the kernel does not require.
pub const CACHES_NOT_PRESENT_ENTRIES: bool = true;

/// Whether the guard epoch, not a shootdown, ends the other CPUs' stale
/// translations of a thread's shadow page (`mm::stack_guard`): true on RISC-V.
/// A hart compares its record with the epoch at every timer tick. A store
/// through a stale shadow-stack entry raises a store/AMO access fault, which a
/// physical memory attribute's refusal raises too, so the trap handler retries
/// one only on a hart that is behind the epoch.
pub const SHADOW_STACKS_BY_EPOCH: bool = true;

/// Invalidate this hart's cached translations of the kernel address `virt`
/// in every address space: `sfence.vma virt, zero` covers every ASID.
///
/// # Safety
/// Must execute in S-mode.
#[cfg(not(test))]
pub unsafe fn flush_kernel_page(virt: u64)
{
    // SAFETY: S-mode (caller contract).
    unsafe { flush_page(virt) };
}

/// Change the permission flags on an existing user-space leaf PTE at `virt`.
///
/// Returns `Err(PagingError::NotMapped)` if any level is not present, and
/// `Err(PagingError::NotGranted)`, leaving the leaf's rights as they were, if
/// `flags` asks for W or X the leaf's grant lacks. On success, rewrites the leaf PTE with the
/// rights of `flags` (preserving the physical address, the USER bit, the
/// grant, and the leaf's memory type (PBMT), whatever `flags.cache`
/// says; `encoding::protected_leaf`), calls `flush_page`, and returns the
/// [`MapOutcome`](crate::mm::paging::MapOutcome) classifying the rights change
/// (a same-frame rewrite, so never `Fresh`).
///
/// A page of a user megapage whose rights `flags` leaves as they are only
/// sets the megapage's A (and D on a writable one), as the rewrite of a 4 KiB
/// leaf does, so a protect of a whole window to the rights it has keeps the
/// megapage. Any other protect of such a page demotes the megapage first
/// ([`demote_large_leaf`]); [`PagingError::OutOfFrames`] when the demotion
/// finds no frame, which the demotion stack excludes.
///
/// The `bool` beside the outcome says whether the page's window may now be
/// one translation, so worth [`promote_user_window`]: the page is a 4 KiB
/// leaf of a pooled leaf table whose first and last entries are valid, and
/// its frame is congruent with `virt` modulo 2 MiB. `false` rules the window
/// out, since every page of a megapage has both.
///
/// # Safety
/// `root_virt` must be the direct-map virtual address of a valid 4 KiB
/// root frame, `aso` must wrap that page table, and the caller must hold its
/// `pt_lock`. Caller must have validated W^X and rights before calling.
#[cfg(not(test))]
// Inlined into both its callers, a one-page SYS_MEM_PROTECT's protect and each
// page of a longer one's piece: out of line, every protect pays a call and its
// flags and outcome through memory.
#[inline(always)]
pub unsafe fn protect_user_page(
    root_virt: u64,
    virt: u64,
    flags: crate::mm::paging::PageFlags,
    aso: &crate::cap::object::AddressSpaceObject,
) -> Result<(crate::mm::paging::MapOutcome, bool), crate::mm::paging::PagingError>
{
    use crate::mm::paging::{PagingError, phys_to_virt};
    // USER (U) is set below to preserve user accessibility.

    // SAFETY: root_virt is direct-map VA of a valid user root PT (caller
    // contract); its reachable child frames are live PT-pool frames.
    let l1 = unsafe { descend_existing(root_virt, virt, root_level(), 1, phys_to_virt) }
        .ok_or(PagingError::NotMapped)?;
    let slot = entry_mut(l1, 1, virt).ok_or(PagingError::NotMapped)?;
    let table_pa = if is_user_large_leaf(*slot)
    {
        let member = large_leaf_member(slot.0, virt);
        let phys = PageTableEntry(member).phys_addr();
        let protected = super::encoding::protected_leaf(
            member,
            PageTableEntry::new_page(phys, flags).0 | USER,
        )?;
        if protected & !MEMBER_OWN == member & !MEMBER_OWN
        {
            // The megapage reads accessed after a protect, as a rewritten
            // 4 KiB leaf does (memory-internals.md § Accessed Bits); D only
            // where the leaf is writable, as `protected` has it.
            leaf_word(slot).fetch_or(protected & MEMBER_OWN, Ordering::Relaxed);
            return Ok((classify_user_map(member, member), false));
        }
        // SAFETY: pt_lock is held and aso wraps this table (caller's
        // contract); the slot holds a user megapage.
        unsafe { demote_large_leaf(slot, aso) }.ok_or(PagingError::OutOfFrames)?
    }
    else if slot.is_present() && slot.0 & LEAF_BITS == 0
    {
        slot.phys_addr()
    }
    else
    {
        return Err(PagingError::NotMapped);
    };
    let pooled = slot.0 & POOLED_TABLE != 0;
    // SAFETY: the entry names a live leaf table, reached through the direct map.
    let l0 = unsafe { table_at(phys_to_virt(table_pa)) };
    // Demote-first (core/kernel/docs/memory-internals.md § NAPOT Contiguity
    // (RISC-V)). The demoted per-page PTE carries the same rights and PA, so
    // the classification below is unaffected.
    if is_napot(l0, virt)
    {
        demote_napot_64k(l0, virt);
    }
    let leaf = entry_mut(l0, 0, virt).ok_or(PagingError::NotMapped)?;
    if !leaf.is_present()
    {
        return Err(PagingError::NotMapped);
    }

    let prior = leaf.0;
    let phys = leaf.phys_addr();
    let new_pte = PageTableEntry(super::encoding::protected_leaf(
        prior,
        PageTableEntry::new_page(phys, flags).0 | USER,
    )?);
    *leaf = new_pte;
    // A group whose 16 leaves the protect leaves alike again is promoted
    // again, as a map promotes one.
    if napot_congruent(virt, phys)
    {
        try_promote_napot_64k(l0, virt);
    }

    // SAFETY: virt is mapped; flush_page is safe for any VA (and kills any
    // cached 64 KiB entry covering it).
    unsafe { flush_page(virt) };
    let may_promote = pooled
        && (virt ^ phys) & (LARGE_LEAF_BYTES - 1) == 0
        && [0, LARGE_LEAF_PAGES - 1]
            .iter()
            .all(|&i| l0.get(i).is_some_and(|e| e.is_present()));
    Ok((classify_user_map(prior, new_pte.0), may_promote))
}

/// Translate a user virtual address to its mapped physical address and raw PTE.
///
/// Walks from the root to the leaf level without modifying any entry or
/// flushing the TLB. Returns `Some((phys_addr, raw_pte_bits))` if the page is
/// present at every level, or `None` if any level is not present.
///
/// A page of a user megapage translates to its frame in the window, with the
/// bits of the 4 KiB leaf the megapage stands for ([`large_leaf_member`]), so
/// every caller reads the leaf the page would have without the promotion. Any
/// other leaf above level 0 yields `None`. NAPOT members are still level-0 leaves: the returned physical address is decoded per page
/// ([`leaf_phys`]); the raw PTE bits carry N and the size encoding.
///
/// # Safety
/// `root_virt` must be the direct-map virtual address of a valid 4 KiB user
/// root page table frame.
#[cfg(not(test))]
pub unsafe fn translate_user_page(root_virt: u64, virt: u64) -> Option<(u64, u64)>
{
    use crate::mm::paging::phys_to_virt;

    // SAFETY: root_virt is direct-map VA of a valid user root PT (caller
    // contract); its reachable child frames are live PT-pool frames.
    let l1 = unsafe { descend_existing(root_virt, virt, root_level(), 1, phys_to_virt) }?;
    let parent = entry(l1, 1, virt)?;
    if is_user_large_leaf(parent)
    {
        let member = large_leaf_member(parent.0, virt);
        return Some((PageTableEntry(member).phys_addr(), member));
    }
    if !parent.is_present() || parent.0 & LEAF_BITS != 0
    {
        return None;
    }
    // SAFETY: a present non-leaf entry names a live leaf table.
    let l0 = unsafe { table_at(phys_to_virt(parent.phys_addr())) };
    let leaf = entry(l0, 0, virt)?;
    if !leaf.is_present()
    {
        return None;
    }

    Some((leaf_phys(leaf, virt), leaf.0))
}

// ── Shootdown-elision classification ──────────────────────────────────────────

/// Classify a leaf-PTE rewrite (`prior` → `new`) into a
/// [`MapOutcome`](crate::mm::paging::MapOutcome) for shootdown elision.
///
/// `prior`/`new` are raw leaf PTE bits (`new` is presumed valid). A not-
/// valid `prior` is a fresh map; a same-frame rights *widening* needs only the
/// spurious-fault retry; any frame change or rights *narrowing* strands a
/// dangerous stale entry and must shoot down. See
/// [`MapOutcome`](crate::mm::paging::MapOutcome) and
/// [memory-internals.md](../../../docs/memory-internals.md) § SMP TLB Shootdown
/// for the full argument.
fn classify_user_map(prior: u64, new: u64) -> crate::mm::paging::MapOutcome
{
    use crate::mm::paging::MapOutcome;

    // Writers demote a NAPOT group before rewriting any member, so the
    // prior PTE is always a plain per-page leaf whose PPN is the true PA.
    debug_assert!(prior & NAPOT == 0, "classify_user_map on a NAPOT member");

    if prior & VALID == 0
    {
        return MapOutcome::Fresh;
    }
    if PageTableEntry(prior).phys_addr() == PageTableEntry(new).phys_addr()
        && map_rights_superset(new, prior)
    {
        MapOutcome::Widen
    }
    else
    {
        MapOutcome::Replace
    }
}

/// Whether `new` grants every user access `prior` granted (leaf R/W/X bits).
///
/// Each access class checks its own bit: R (load), W (store), X (fetch).
fn map_rights_superset(new: u64, prior: u64) -> bool
{
    let r_ok = prior & READ == 0 || new & READ != 0;
    let w_ok = prior & WRITE == 0 || new & WRITE != 0;
    let x_ok = prior & EXECUTE == 0 || new & EXECUTE != 0;
    r_ok && w_ok && x_ok
}

// ── Spurious-fault classification ─────────────────────────────────────────────

/// Whether a leaf PTE grants a user-mode `access`.
///
/// A user page fault is *spurious* (stale TLB) only when the live PTE is
/// valid, user-accessible (U), and already grants the access: a load needs
/// `READ`, a store or AMO needs `WRITE`, a fetch needs `EXECUTE`. The kernel
/// does not make execute-only pages readable (MXR is kept clear), so each
/// access checks exactly its own bit. The NAPOT N bit does not participate: a
/// NAPOT member carries the same V/U/R/W/X bits as the per-page leaf it stands
/// for.
fn pte_permits_user_access(pte: u64, access: UserAccess) -> bool
{
    let grant = match access
    {
        UserAccess::Load => READ,
        UserAccess::Store => WRITE,
        UserAccess::Fetch => EXECUTE,
    };
    pte & VALID != 0 && pte & USER != 0 && pte & grant != 0
}

/// The access a user leaf PTE (from [`translate_user_page`]) grants, or
/// `None` when it is not valid or not user-accessible: R, W and X as they are,
/// and `cache` the memory type its PBMT selects (the decoder is
/// `encoding::user_leaf_flags`).
pub fn user_leaf_flags(pte: u64) -> Option<PageFlags>
{
    super::encoding::user_leaf_flags(pte)
}

/// The [`LeafGrant`] a user leaf PTE (from [`translate_user_page`]) records
/// in its RSW bits (the decoder is `encoding::user_leaf_grant`).
pub fn user_leaf_grant(pte: u64) -> LeafGrant
{
    super::encoding::user_leaf_grant(pte)
}

/// The A and D bits a user `access` that the leaf `pte` permits needs set
/// before a Svade hart completes it: A, and D too for a store. Returns the leaf
/// with them set, or `None` when the leaf already carries them.
fn svade_update(pte: u64, access: UserAccess) -> Option<u64>
{
    let needed = access_bits(access);
    (pte & needed != needed).then_some(pte | needed)
}

/// The bits a leaf needs for `access` to complete without a fault under
/// Svade: A, and D for a store.
fn access_bits(access: UserAccess) -> u64
{
    match access
    {
        UserAccess::Store => ACCESSED | DIRTY,
        UserAccess::Load | UserAccess::Fetch => ACCESSED,
    }
}

/// Classify a userspace page fault at `va` as one the hart resolves on retry,
/// setting the A (and D) bit the access needs where the leaf lacks it.
///
/// Walks the *current* (`satp`) page tables for `va` and returns `false` for
/// any genuine fault (unmapped, or the live mapping still forbids the
/// access); the caller then delivers it as a genuine fault per
/// [fault-handling.md](../../../../../docs/fault-handling.md). When the live
/// leaf is user-accessible and permits `access`, the fault is either a stale
/// TLB entry or, under Svade, a leaf whose A bit `SYS_ASPACE_HARVEST` cleared
/// (or a writable leaf without D, on a store): the walk sets the missing bits
/// with one compare-and-swap ([`svade_update`]) and returns `true`, and the
/// caller flushes the local entry and retries the access. A failed swap also
/// returns `true`: the leaf changed under it, and the retried access faults
/// again into this check if it still needs to. Each `true` either finds the
/// bits set or sets them, so the retry completes unless the leaf changes
/// again, and no retry counter is needed.
///
/// The swap runs without `pt_lock`. SIE is clear and the space is active on
/// this hart, so a teardown that frees the leaf's table waits for this hart's
/// acknowledgement of its shootdown before the frame can be reused; a freed
/// frame holds no valid leaf, so a swap on one fails. For a NAPOT member the
/// bits are set on every alias of its group ([`napot_set_bits`]), as the
/// Svnapot extension recommends: a hart may read any alias for the page, and
/// one that read an alias still lacking the bits would fault again on each
/// retry.
///
/// A user megapage takes the bits on its own word, by the same swap: the hart
/// reads A and D there for every page of the window. A promotion or demotion
/// that replaces the word meanwhile fails the swap, and the retry walks
/// again; a promotion's fence waits for this hart, so the bits a swap sets in
/// the replaced table are folded into the megapage (`finish_user_promotion`).
///
/// # Safety
/// Must run in S-mode in the faulting thread's context, i.e. before `satp` has
/// been changed by a context switch, with SIE clear.
#[cfg(not(test))]
pub unsafe fn user_fault_is_spurious(va: u64, access: UserAccess) -> bool
{
    use crate::mm::paging::phys_to_virt;

    // SAFETY: S-mode; reads satp to recover the active page-table root.
    let root_virt = phys_to_virt(unsafe { read_root_phys() });
    // SAFETY: root_virt is the direct-map VA of the active root; its tables
    // stay allocated while this hart, with SIE clear, runs the space (above).
    let Some(l1) = (unsafe { descend_existing(root_virt, va, root_level(), 1, phys_to_virt) })
    else
    {
        return false;
    };
    let Some(parent) = entry_mut(l1, 1, va)
    else
    {
        return false;
    };
    // Acquire: a table a demotion linked meanwhile is read after its entries.
    let parent_word = leaf_word(parent).load(Ordering::Acquire);
    if is_user_large_leaf(PageTableEntry(parent_word))
    {
        if !pte_permits_user_access(parent_word, access)
        {
            return false;
        }
        if let Some(updated) = svade_update(parent_word, access)
        {
            // A failure means the entry changed; the retry re-evaluates it.
            let _ = leaf_word(parent).compare_exchange(
                parent_word,
                updated,
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        return true;
    }
    if parent_word & VALID == 0 || parent_word & LEAF_BITS != 0
    {
        return false;
    }
    // SAFETY: a present non-leaf entry names a live leaf table, which stays
    // allocated while this hart, with SIE clear, runs the space (above).
    let l0 = unsafe { table_at(phys_to_virt(PageTableEntry(parent_word).phys_addr())) };
    let Some(slot) = entry_mut(l0, 0, va)
    else
    {
        return false;
    };
    let word = leaf_word(slot);
    let pte = word.load(Ordering::Relaxed);
    if !pte_permits_user_access(pte, access)
    {
        return false;
    }
    if pte & NAPOT != 0
    {
        // The hart may have read any alias of the group for this page, so the
        // faulting slot's own A and D do not show whether the alias it read
        // lacked them: set the bits on every alias that lacks them.
        napot_set_bits(l0, va, pte, access_bits(access));
        return true;
    }
    match svade_update(pte, access)
    {
        None => true,
        Some(updated) =>
        {
            // A failure means the leaf changed; the retry re-evaluates it.
            let _ = word.compare_exchange(pte, updated, Ordering::Relaxed, Ordering::Relaxed);
            true
        }
    }
}

/// The `FAULT_ACCESS_PRESENT` bit a fault message carries for a fault at the
/// user address `va` that no trap cause describes (a kernel copy's, delivered
/// by the syscall dispatcher): always clear, as for every RISC-V fault
/// message, since `scause` does not encode presence
/// (docs/fault-handling.md § Fault Message).
///
/// # Safety
/// None on RISC-V; `unsafe` for parity with the x86-64 walk.
#[cfg(not(test))]
pub unsafe fn copy_fault_present(_va: u64) -> bool
{
    false
}

// ── TLB flush operations ──────────────────────────────────────────────────────

/// Flush all TLB entries for all address spaces.
///
/// Uses `sfence.vma` with both arguments zero to invalidate all TLB entries.
/// Used by the TLB shootdown IPI handler.
///
/// # Safety
/// Must be called in supervisor mode. Caller must ensure this hart is not in
/// the middle of a page table walk that would be invalidated by the flush.
#[cfg(not(test))]
pub unsafe fn flush_tlb_all()
{
    // SAFETY: sfence.vma with both arguments zero invalidates all TLB entries.
    unsafe {
        core::arch::asm!("sfence.vma zero, zero", options(nostack, preserves_flags),);
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;

    // ── PTE construction ──────────────────────────────────────────────────────

    #[test]
    fn new_table_sets_valid_clears_rwx()
    {
        let pte = PageTableEntry::new_table(0x1000);
        assert!(pte.is_present());
        assert_eq!(pte.0 & READ, 0);
        assert_eq!(pte.0 & WRITE, 0);
        assert_eq!(pte.0 & EXECUTE, 0);
    }

    #[test]
    fn new_page_rw_sets_read_write_clears_execute()
    {
        let flags = PageFlags {
            readable: true,
            writable: true,
            executable: false,
            cache: crate::mm::paging::CacheMode::WriteBack,
        };
        let pte = PageTableEntry::new_page(0x2000, flags);
        assert!(pte.is_present());
        assert!(pte.0 & READ != 0);
        assert!(pte.0 & WRITE != 0);
        assert_eq!(pte.0 & EXECUTE, 0);
    }

    // Defect caught: a leaf with R or X set, which is an ordinary page or a
    // reserved encoding, or without A or D, which an Svade hart faults on.
    #[test]
    fn a_shadow_stack_page_is_writable_alone()
    {
        let pte = PageTableEntry::new_shadow_stack_page(0x5000);
        assert!(pte.is_present());
        assert_eq!(pte.0 & (LEAF_BITS | USER | PBMT_MASK), WRITE);
        assert_eq!(pte.0 & (ACCESSED | DIRTY), ACCESSED | DIRTY);
        assert_eq!(pte.phys_addr(), 0x5000);
    }

    #[test]
    fn new_page_rx_sets_read_execute_clears_write()
    {
        let flags = PageFlags {
            readable: true,
            writable: false,
            executable: true,
            cache: crate::mm::paging::CacheMode::WriteBack,
        };
        let pte = PageTableEntry::new_page(0x3000, flags);
        assert!(pte.0 & READ != 0);
        assert_eq!(pte.0 & WRITE, 0);
        assert!(pte.0 & EXECUTE != 0);
    }

    #[test]
    fn new_page_uncacheable_sets_pbmt_io()
    {
        let flags = PageFlags {
            readable: true,
            writable: true,
            executable: false,
            cache: crate::mm::paging::CacheMode::Uncacheable,
        };
        let pte = PageTableEntry::new_page(0x4000, flags);
        assert_eq!(pte.0 & PBMT_MASK, PBMT_IO);
        // The PBMT field must not disturb the PPN.
        assert_eq!(pte.phys_addr(), 0x4000);
    }

    #[test]
    fn new_page_cacheable_leaves_pbmt_pma()
    {
        let flags = PageFlags {
            readable: true,
            writable: true,
            executable: false,
            cache: crate::mm::paging::CacheMode::WriteBack,
        };
        let pte = PageTableEntry::new_page(0x5000, flags);
        assert_eq!(pte.0 & PBMT_MASK, 0);
    }

    // Defect caught: a write-through leaf left PMA (cached, so a reset loses
    // its newest stores) or made IO (device ordering on RAM).
    #[test]
    fn new_page_write_through_sets_pbmt_nc()
    {
        let flags = PageFlags {
            readable: true,
            writable: true,
            executable: false,
            cache: crate::mm::paging::CacheMode::WriteThrough,
        };
        let pte = PageTableEntry::new_page(0x6000, flags);
        assert_eq!(pte.0 & PBMT_MASK, 0b01 << 61);
        assert_eq!(pte.phys_addr(), 0x6000);
    }

    // ── NAPOT promotion / demotion ────────────────────────────────────────────

    const MMIO_FLAGS: PageFlags = PageFlags {
        readable: true,
        writable: true,
        executable: false,
        cache: crate::mm::paging::CacheMode::Uncacheable,
    };

    /// A level-0 table with `n` consecutive leaves at `start` mapping
    /// `base_pa + i*4096` with `flags`.
    fn table_with_run(
        start: usize,
        n: usize,
        base_pa: u64,
        flags: PageFlags,
    ) -> [PageTableEntry; 512]
    {
        let mut t = [PageTableEntry(0); 512];
        for i in 0..n
        {
            t[start + i] = PageTableEntry::new_page(base_pa + i as u64 * 4096, flags);
        }
        t
    }

    /// VA whose `vpn[0]` is `idx` (level-0 index ↔ VA bits [20:12]).
    fn va_at(idx: usize) -> u64
    {
        (idx as u64) << 12
    }

    // Defect caught: a group written in one step that differs from the group
    // the per-page installs and a promotion produce (another frame, lost
    // rights or A and D, no N bit), or one written over a mapped page.
    #[test]
    fn napot_group_install_matches_per_page_promotion()
    {
        let mut promoted = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        try_promote_napot_64k(&mut promoted, va_at(16));
        let mut t = [PageTableEntry(0); 512];
        let first = PageTableEntry::new_page(0x1_0000, RAM_FLAGS).0;
        assert!(install_napot_group(&mut t, va_at(20), first));
        assert!(t.iter().zip(&promoted).all(|(a, b)| a.0 == b.0));

        let mut busy = [PageTableEntry(0); 512];
        busy[25] = PageTableEntry::new_page(0x9000, RAM_FLAGS);
        let before = busy;
        assert!(!install_napot_group(&mut busy, va_at(16), first));
        assert!(busy.iter().zip(&before).all(|(a, b)| a.0 == b.0));
    }

    #[test]
    fn napot_promotion_encodes_group()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, MMIO_FLAGS);
        try_promote_napot_64k(&mut t, va_at(20));
        let first = t[16];
        assert_ne!(first.0 & NAPOT, 0);
        // ppn[3:0] must carry the 64 KiB size encoding.
        assert_eq!(first.0 & (0xF << 10), NAPOT_64K_PPN);
        // Every member is bit-identical.
        for entry in &t[16..32]
        {
            assert_eq!(entry.0, first.0);
        }
        // Untouched outside the group.
        assert_eq!(t[15].0, 0);
        assert_eq!(t[32].0, 0);
    }

    #[test]
    fn napot_leaf_phys_reconstructs_all_offsets()
    {
        let mut t = table_with_run(0, 16, 0x1_0000, MMIO_FLAGS);
        try_promote_napot_64k(&mut t, va_at(0));
        for (i, entry) in t.iter().enumerate().take(16)
        {
            assert_eq!(leaf_phys(*entry, va_at(i)), 0x1_0000 + i as u64 * 4096);
        }
    }

    #[test]
    fn napot_demotion_round_trips()
    {
        let original = table_with_run(48, 16, 0x3_0000, MMIO_FLAGS);
        let mut t = original;
        try_promote_napot_64k(&mut t, va_at(48));
        assert_ne!(t[48].0 & NAPOT, 0);
        demote_napot_64k(&mut t, va_at(50));
        for i in 0..512
        {
            assert_eq!(t[i].0, original[i].0);
        }
    }

    const RAM_FLAGS: PageFlags = PageFlags {
        cache: crate::mm::paging::CacheMode::WriteBack,
        ..MMIO_FLAGS
    };

    // Defect caught: a cacheable (PMA) run, the demand-paged memory Svnapot
    // coalescing is for, left as 16 translations.
    #[test]
    fn napot_promotion_covers_cacheable_run()
    {
        let original = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        let mut t = original;
        try_promote_napot_64k(&mut t, va_at(16));
        assert_ne!(t[16].0 & NAPOT, 0);
        assert_eq!(t[16].0 & PBMT_MASK, 0);
        for (i, entry) in t.iter().enumerate().skip(16).take(16)
        {
            assert_eq!(entry.0, t[16].0);
            assert_eq!(
                leaf_phys(*entry, va_at(i)),
                0x1_0000 + (i as u64 - 16) * 4096
            );
        }
        demote_napot_64k(&mut t, va_at(30));
        assert!(t.iter().zip(&original).all(|(a, b)| a.0 == b.0));
    }

    // Defect caught: the map and protect paths skipping promotion of a page
    // that a group could hold, or walking the group for one it cannot.
    #[test]
    fn napot_congruent_only_when_pa_and_va_agree_within_64k()
    {
        assert!(napot_congruent(0x4_3000, 0x8013_3000));
        assert!(napot_congruent(0x4_0000, 0x8000_0000));
        assert!(!napot_congruent(0x4_3000, 0x8013_4000));
        assert!(!napot_congruent(0x4_0000, 0x8000_1000));
    }

    #[test]
    fn napot_promotion_refused_for_mixed_memory_types()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        t[25] = PageTableEntry::new_page(0x1_0000 + 9 * 4096, MMIO_FLAGS);
        try_promote_napot_64k(&mut t, va_at(16));
        assert_eq!(t[16].0 & NAPOT, 0);
    }

    // Defect caught: a group refused because a harvest cleared one leaf's A,
    // or promoted with one A and D for all, which drops a member's bits or
    // invents them; demotion must give each page back its own.
    #[test]
    fn napot_promotion_ignores_and_keeps_each_members_accessed_and_dirty()
    {
        let mut original = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        original[19].0 &= !ACCESSED;
        original[23].0 &= !(ACCESSED | DIRTY);
        let mut t = original;
        try_promote_napot_64k(&mut t, va_at(16));
        assert_ne!(t[16].0 & NAPOT, 0);
        for i in 16..32
        {
            assert_eq!(t[i].0 & MEMBER_OWN, original[i].0 & MEMBER_OWN);
            assert_eq!(t[i].0 & !MEMBER_OWN, t[16].0 & !MEMBER_OWN);
        }
        demote_napot_64k(&mut t, va_at(16));
        let group_bits = original[16..32]
            .iter()
            .fold(0, |bits, e| bits | (e.0 & MEMBER_OWN));
        for (i, (a, b)) in t.iter().zip(&original).enumerate()
        {
            let spread = if (16..32).contains(&i) { group_bits } else { 0 };
            assert_eq!(a.0, b.0 | spread);
        }
    }

    // Defect caught: a demotion that leaves each page its own slot's A and D,
    // which a hart may have set for another page of the group, so a page
    // accessed or written through another alias reads clean once demoted.
    #[test]
    fn napot_demotion_gives_every_page_the_groups_accessed_and_dirty()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        try_promote_napot_64k(&mut t, va_at(16));
        for entry in &mut t[16..32]
        {
            entry.0 &= !(ACCESSED | DIRTY);
        }
        t[25].0 |= ACCESSED | DIRTY;
        demote_napot_64k(&mut t, va_at(16));
        for entry in &t[16..32]
        {
            assert_eq!(entry.0 & NAPOT, 0);
            assert_eq!(entry.0 & MEMBER_OWN, ACCESSED | DIRTY);
        }
    }

    // Defect caught: a harvest clearing members of a group its span cuts, or
    // of a group the read did not report whole, which may hold the only
    // record of an access to a page outside the span or not reported.
    #[test]
    fn napot_group_clearable_only_when_covered_and_reported_whole()
    {
        let base = 0x40_0000;
        let group = 16 * 4096;
        let all = |_: u64| true;
        let page = base + 3 * 4096;
        assert!(napot_group_clearable(page, base, base + group, &all));
        assert!(napot_group_clearable(
            page,
            base - 4096,
            base + 2 * group,
            &all
        ));
        assert!(!napot_group_clearable(
            page,
            base,
            base + group - 4096,
            &all
        ));
        assert!(!napot_group_clearable(
            page,
            base + 4096,
            base + group,
            &all
        ));
        let but_one = |va: u64| va != base + 9 * 4096;
        assert!(!napot_group_clearable(page, base, base + group, &but_one));
    }

    // Defect caught: a member read as not accessed because the hart set A on
    // another alias of the group.
    #[test]
    fn napot_group_reads_accessed_when_any_member_has_accessed()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        try_promote_napot_64k(&mut t, va_at(16));
        for entry in &mut t[16..32]
        {
            entry.0 &= !ACCESSED;
        }
        assert!(!napot_group_accessed(&mut t, va_at(18)));
        t[29].0 |= ACCESSED;
        assert!(napot_group_accessed(&mut t, va_at(18)));
    }

    // Defect caught: the fault path set A on the faulting slot alone, so a
    // hart that reads another alias lacking A faults on every retry.
    #[test]
    fn napot_set_bits_sets_every_alias()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        try_promote_napot_64k(&mut t, va_at(16));
        for entry in &mut t[16..32]
        {
            entry.0 &= !(ACCESSED | DIRTY);
        }
        let member = t[20].0;
        napot_set_bits(&mut t, va_at(20), member, ACCESSED | DIRTY);
        for entry in &t[16..32]
        {
            assert_eq!(entry.0, member | ACCESSED | DIRTY);
        }
    }

    // Defect caught: the lock-free fault path writing the group's bits into a
    // slot a writer under `pt_lock` demoted or replaced meanwhile.
    #[test]
    fn napot_set_bits_skips_a_slot_no_longer_an_alias()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        try_promote_napot_64k(&mut t, va_at(16));
        for entry in &mut t[16..32]
        {
            entry.0 &= !ACCESSED;
        }
        let member = t[16].0;
        let replaced = PageTableEntry::new_page(0x9_0000, RAM_FLAGS).0 & !ACCESSED;
        t[21] = PageTableEntry(replaced);
        napot_set_bits(&mut t, va_at(16), member, ACCESSED);
        assert_eq!(t[21].0, replaced);
        for i in (16..32).filter(|&i| i != 21)
        {
            assert_eq!(t[i].0, member | ACCESSED);
        }
    }

    #[test]
    fn napot_promotion_refused_for_noncontiguous_phys()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, MMIO_FLAGS);
        t[20] = PageTableEntry::new_page(0x9_0000, MMIO_FLAGS);
        let before = t[16].0;
        try_promote_napot_64k(&mut t, va_at(16));
        assert_eq!(t[16].0, before);
        assert_eq!(t[16].0 & NAPOT, 0);
    }

    #[test]
    fn napot_promotion_refused_for_partial_group()
    {
        let mut t = table_with_run(16, 15, 0x1_0000, MMIO_FLAGS);
        try_promote_napot_64k(&mut t, va_at(16));
        assert_eq!(t[16].0 & NAPOT, 0);
    }

    #[test]
    fn napot_promotion_refused_for_unaligned_phys_base()
    {
        // Contiguous but starting at a non-64 KiB-aligned PA.
        let mut t = table_with_run(16, 16, 0x1_1000, MMIO_FLAGS);
        try_promote_napot_64k(&mut t, va_at(16));
        assert_eq!(t[16].0 & NAPOT, 0);
    }

    #[test]
    fn napot_promotion_refused_for_mixed_rights()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, MMIO_FLAGS);
        t[21] = PageTableEntry::new_page(
            0x1_0000 + 5 * 4096,
            PageFlags {
                writable: false,
                ..MMIO_FLAGS
            },
        );
        try_promote_napot_64k(&mut t, va_at(16));
        assert_eq!(t[16].0 & NAPOT, 0);
    }

    #[test]
    fn phys_addr_roundtrip()
    {
        let pa: u64 = 0x8020_0000;
        let pte = PageTableEntry::new_table(pa);
        assert_eq!(pte.phys_addr(), pa);
    }

    #[test]
    fn is_present_false_for_zero_entry()
    {
        assert!(!PageTableEntry(0).is_present());
    }

    // ── VA index extraction ───────────────────────────────────────────────────

    const ALL_MODES: [PagingMode; 3] = [PagingMode::Sv39, PagingMode::Sv48, PagingMode::Sv57];

    #[test]
    fn kernel_half_base_root_index_is_256_in_every_mode()
    {
        for mode in ALL_MODES
        {
            let top = mode.levels() - 1;
            assert_eq!(vpn_index(top, mode.kernel_va_base()), 256);
            for level in 0..top
            {
                assert_eq!(vpn_index(level, mode.kernel_va_base()), 0);
            }
        }
        // The direct map sits at the active mode's kernel-half base
        // (host-test default: Sv48).
        assert_eq!(vpn_index(3, crate::mm::paging::direct_map_base()), 256);
    }

    #[test]
    fn kernel_image_base_root_index_per_mode()
    {
        // The kernel links at the top-2-GiB VA, canonical in every mode.
        let kv: u64 = 0xFFFF_FFFF_8000_0000;
        assert_eq!(vpn_index(PagingMode::Sv39.levels() - 1, kv), 510);
        assert_eq!(vpn_index(PagingMode::Sv48.levels() - 1, kv), 511);
        assert_eq!(vpn_index(PagingMode::Sv57.levels() - 1, kv), 511);
        assert_eq!(vpn_index(1, kv), 0);
    }

    #[test]
    fn test_default_mode_is_sv48()
    {
        assert_eq!(paging_mode(), PagingMode::Sv48);
    }

    // ── Spurious-fault classification ──────────────────────────────────────────

    #[test]
    fn permits_load_only_when_readable()
    {
        let x_only = VALID | USER | EXECUTE; // execute-only, MXR clear
        let r = VALID | USER | READ;
        assert!(!pte_permits_user_access(x_only, UserAccess::Load));
        assert!(pte_permits_user_access(r, UserAccess::Load));
    }

    #[test]
    fn permits_store_only_when_writable()
    {
        let ro = VALID | USER | READ;
        let rw = VALID | USER | READ | WRITE;
        assert!(!pte_permits_user_access(ro, UserAccess::Store));
        assert!(pte_permits_user_access(rw, UserAccess::Store));
    }

    #[test]
    fn permits_fetch_only_when_executable()
    {
        let rw = VALID | USER | READ | WRITE;
        let rx = VALID | USER | READ | EXECUTE;
        assert!(!pte_permits_user_access(rw, UserAccess::Fetch));
        assert!(pte_permits_user_access(rx, UserAccess::Fetch));
    }

    #[test]
    fn rejects_non_user_and_invalid_pages()
    {
        // Valid + RWX but supervisor-only (U clear): a U-mode access is genuine.
        let kernel = VALID | READ | WRITE | EXECUTE;
        assert!(!pte_permits_user_access(kernel, UserAccess::Load));
        // Invalid: genuine fault regardless of other bits.
        let invalid = USER | READ | WRITE | EXECUTE;
        assert!(!pte_permits_user_access(invalid, UserAccess::Load));
    }

    #[test]
    fn svade_update_sets_accessed_for_a_load_or_fetch()
    {
        let harvested = VALID | USER | READ | EXECUTE | DIRTY;
        assert_eq!(
            svade_update(harvested, UserAccess::Load),
            Some(harvested | ACCESSED)
        );
        assert_eq!(
            svade_update(harvested, UserAccess::Fetch),
            Some(harvested | ACCESSED)
        );
        assert_eq!(svade_update(harvested | ACCESSED, UserAccess::Load), None);
    }

    #[test]
    fn svade_update_sets_accessed_and_dirty_for_a_store()
    {
        let rw = VALID | USER | READ | WRITE;
        assert_eq!(
            svade_update(rw, UserAccess::Store),
            Some(rw | ACCESSED | DIRTY)
        );
        assert_eq!(
            svade_update(rw | ACCESSED, UserAccess::Store),
            Some(rw | ACCESSED | DIRTY)
        );
        assert_eq!(svade_update(rw | ACCESSED | DIRTY, UserAccess::Store), None);
    }

    // ── Shootdown-elision classification ───────────────────────────────────────

    use crate::mm::paging::MapOutcome;

    const FRAME_A: u64 = 0x10_000;
    const FRAME_B: u64 = 0x20_000;

    /// The rights of a test leaf, as the classification cases need them.
    #[derive(Clone, Copy)]
    enum Rights
    {
        ReadOnly,
        Writable,
        Executable,
    }

    /// Raw leaf PTE bits: valid user page on `frame` with `rights`.
    fn leaf(frame: u64, rights: Rights) -> u64
    {
        let pte = VALID | USER | ((frame >> 12) << 10) | READ;
        match rights
        {
            Rights::ReadOnly => pte,
            Rights::Writable => pte | WRITE,
            Rights::Executable => pte | EXECUTE,
        }
    }

    #[test]
    fn classify_fresh_when_prior_invalid()
    {
        assert_eq!(
            classify_user_map(0, leaf(FRAME_A, Rights::Writable)),
            MapOutcome::Fresh
        );
    }

    #[test]
    fn classify_widen_when_adding_write_same_frame()
    {
        let prior = leaf(FRAME_A, Rights::ReadOnly); // R--
        let new = leaf(FRAME_A, Rights::Writable); // RW-
        assert_eq!(classify_user_map(prior, new), MapOutcome::Widen);
    }

    #[test]
    fn classify_widen_when_adding_exec_same_frame()
    {
        let prior = leaf(FRAME_A, Rights::ReadOnly); // R--
        let new = leaf(FRAME_A, Rights::Executable); // R-X
        assert_eq!(classify_user_map(prior, new), MapOutcome::Widen);
    }

    #[test]
    fn classify_widen_when_identical()
    {
        let pte = leaf(FRAME_A, Rights::Writable);
        assert_eq!(classify_user_map(pte, pte), MapOutcome::Widen);
    }

    #[test]
    fn classify_replace_when_narrowing_write()
    {
        let prior = leaf(FRAME_A, Rights::Writable); // RW-
        let new = leaf(FRAME_A, Rights::ReadOnly); // R--
        assert_eq!(classify_user_map(prior, new), MapOutcome::Replace);
    }

    #[test]
    fn classify_replace_when_narrowing_exec()
    {
        let prior = leaf(FRAME_A, Rights::Executable); // R-X
        let new = leaf(FRAME_A, Rights::ReadOnly); // R--
        assert_eq!(classify_user_map(prior, new), MapOutcome::Replace);
    }

    #[test]
    fn classify_replace_when_frame_changes()
    {
        let prior = leaf(FRAME_A, Rights::Writable);
        let new = leaf(FRAME_B, Rights::Writable);
        assert_eq!(classify_user_map(prior, new), MapOutcome::Replace);
    }

    // ── Leaf scan ─────────────────────────────────────────────────────────────

    /// A page-table frame on the host heap; its host address stands for its
    /// physical address (host addresses lie below bit 56, so `PPN_MASK` keeps
    /// them), and the scan reaches it through an identity translation.
    #[repr(C, align(4096))]
    struct Table([PageTableEntry; 512]);

    /// A user space under a mode, built on host frames: the path from the root
    /// to one level-1 table over the 1 GiB-aligned `base`, whose entry 0 and
    /// entry 2 name leaf tables, whose entry 1 is a user megapage, and whose
    /// entry 3 is a supervisor megapage over the bait, every entry of which is
    /// a valid user "leaf", so a scan that read a megapage's frame as a table
    /// would report them. Entry 2's table holds a NAPOT group in slots 16..32.
    /// `leaves` lists each leaf in VA order, the user megapage's 512 pages
    /// among them.
    struct Space
    {
        _boxes: Vec<Box<Table>>,
        root: u64,
        top: usize,
        base: u64,
        leaves: Vec<(u64, u64, u64)>,
    }

    impl Space
    {
        /// The end of the level-1 table's span: every leaf lies below it.
        fn hi(&self) -> u64
        {
            self.base + (1 << 30)
        }

        /// Scan `[start, hi)` with `budget`, taking every leaf until
        /// `refuse` names one; the leaves taken and where the scan stopped.
        fn scan(
            &self,
            start: u64,
            budget: usize,
            refuse: Option<u64>,
        ) -> (Vec<(u64, u64, u64)>, u64)
        {
            let mut got = Vec::new();
            let mut on_leaf = |va, pa, bits| {
                if refuse == Some(va)
                {
                    return false;
                }
                got.push((va, pa, bits));
                true
            };
            let mut scan = LeafScan {
                budget,
                to_virt: |pa| pa,
                on_leaf: &mut on_leaf,
            };
            // SAFETY: every table of the space is a live host frame reached
            // through its address (identity translation); the boxes are not
            // touched while the scan reads.
            let stop = unsafe { scan.table(self.root, self.top, start, self.hi()) };
            (got, stop.unwrap_or(self.hi()))
        }
    }

    fn base_for(mode: PagingMode) -> u64
    {
        match mode
        {
            PagingMode::Sv39 => 0x20_4000_0000,
            PagingMode::Sv48 => 0x7F_4000_0000,
            PagingMode::Sv57 => 0x00F0_7F40_4000_0000,
        }
    }

    /// The frame of the user megapage of [`space`]: 2 MiB-aligned.
    const LARGE_BASE: u64 = 0xC000_0000;

    fn space(mode: PagingMode) -> Space
    {
        let base = base_for(mode);
        let top = mode.levels() - 1;
        // The path's tables (root to level 1), two leaf tables, the bait.
        let mut boxes: Vec<Box<Table>> = (0..top + 3)
            .map(|_| Box::new(Table([PageTableEntry(0); 512])))
            .collect();
        let addr = |t: &Table| core::ptr::from_ref(t) as u64;
        let addrs: Vec<u64> = boxes.iter().map(|t| addr(t)).collect();
        let (l1, pt_a, pt_b, bait) = (top - 1, top, top + 1, top + 2);
        for (i, level) in (2..=top).rev().enumerate()
        {
            boxes[i].0[vpn_index(level, base)] = PageTableEntry::new_table(addrs[i + 1]);
        }
        let ppn = |pa: u64| (pa >> 2) & PPN_MASK;
        boxes[bait].0 = [PageTableEntry(VALID | READ | USER | ppn(addrs[bait])); 512];
        boxes[l1].0[0] = PageTableEntry::new_table(addrs[pt_a]);
        let large = VALID | READ | WRITE | USER | ACCESSED | DIRTY | ppn(LARGE_BASE);
        boxes[l1].0[1] = PageTableEntry(large);
        boxes[l1].0[2] = PageTableEntry::new_table(addrs[pt_b]);
        boxes[l1].0[3] = PageTableEntry(VALID | READ | ppn(addrs[bait]));
        let mut leaves = Vec::new();
        for (pt, l1_index, slot, write) in [
            (pt_a, 0u64, 0usize, WRITE),
            (pt_a, 0, 1, WRITE),
            (pt_a, 0, 2, EXECUTE),
            (pt_a, 0, 511, 0),
            (pt_b, 2, 0, WRITE),
        ]
        {
            let va = base + (l1_index << 21) + ((slot as u64) << 12);
            let frame = 0x8000_0000 + ((slot as u64) << 12) + (l1_index << 24);
            let bits = VALID | READ | USER | write | ppn(frame);
            boxes[pt].0[slot] = PageTableEntry(bits);
            leaves.push((va, frame, bits));
            if l1_index == 0 && slot == 511
            {
                for page in 0..512u64
                {
                    let frame = LARGE_BASE + (page << 12);
                    leaves.push((
                        base + (1 << 21) + (page << 12),
                        frame,
                        (large & !PPN_MASK) | ppn(frame),
                    ));
                }
            }
        }
        // A 64 KiB NAPOT group over a 64 KiB-aligned base: each member carries
        // the base's PPN with the size encoding in ppn[3:0].
        let napot_base = 0x9000_0000u64;
        let member = VALID | READ | USER | PBMT_IO | NAPOT | ppn(napot_base) | NAPOT_64K_PPN;
        for (slot, entry) in boxes[pt_b].0.iter_mut().enumerate().skip(16).take(16)
        {
            *entry = PageTableEntry(member);
            let va = base + (2 << 21) + ((slot as u64) << 12);
            leaves.push((va, napot_base + ((slot as u64 - 16) << 12), member));
        }
        Space {
            _boxes: boxes,
            root: addrs[0],
            top,
            base,
            leaves,
        }
    }

    // The defects caught: a scan that misses a leaf, reports one out of VA
    // order or with another frame or bits, reports a NAPOT member's group
    // base instead of its own frame, or reads a megapage's frame as a table.
    #[test]
    fn a_leaf_scan_reports_every_valid_leaf_in_va_order()
    {
        for mode in ALL_MODES
        {
            let s = space(mode);
            let (got, stop) = s.scan(s.base, usize::MAX, None);
            assert_eq!(got, s.leaves, "{mode:?}");
            assert_eq!(stop, s.hi(), "{mode:?}");
            let (got, _) = s.scan(s.leaves[2].0, usize::MAX, None);
            assert_eq!(got, s.leaves[2..], "{mode:?}: a scan from a leaf's VA");
        }
    }

    // The defects caught: a budget that is not honoured, a resume VA that
    // skips a leaf or repeats one, or a resumed scan that makes no progress.
    #[test]
    fn a_budgeted_leaf_scan_resumes_where_it_stopped()
    {
        for mode in ALL_MODES
        {
            let s = space(mode);
            for budget in [s.top + 1, s.top + 2, s.top + 5, 64, 600]
            {
                let mut all = Vec::new();
                let mut start = s.base;
                while start < s.hi()
                {
                    let (got, stop) = s.scan(start, budget, None);
                    assert!(
                        stop > start,
                        "{mode:?} budget {budget}: no progress at {start:#x}"
                    );
                    all.extend(got);
                    start = stop;
                }
                assert_eq!(all, s.leaves, "{mode:?} budget {budget}");
            }
        }
    }

    // The defect caught: a refused leaf that is skipped instead of reported as
    // the place to resume, a page of a megapage included, and a scan resumed
    // inside a megapage's window that does not start at the page it names.
    #[test]
    fn a_refused_leaf_stops_the_scan_at_its_va()
    {
        for mode in ALL_MODES
        {
            let s = space(mode);
            for refused in [4, 100, 515, 517, 520]
            {
                let (got, stop) = s.scan(s.base, usize::MAX, Some(s.leaves[refused].0));
                assert_eq!(got, s.leaves[..refused], "{mode:?} {refused}");
                assert_eq!(stop, s.leaves[refused].0, "{mode:?} {refused}");
                let (rest, _) = s.scan(stop, usize::MAX, None);
                assert_eq!(rest, s.leaves[refused..], "{mode:?} {refused}");
            }
        }
    }

    // The defect caught: a large leaf whose pages are not each charged to the
    // budget, so that one entry of it passes 512 pages and the scan holds
    // pt_lock past the budget's bound; and a scan stopped inside the window
    // that does not name the first page it did not pass.
    #[test]
    fn each_page_of_a_large_leaf_costs_one_budget_entry()
    {
        for mode in ALL_MODES
        {
            let s = space(mode);
            let window = s.base + (1 << 21);
            // leaves[4] is the large leaf's first page, after pt_a's four.
            assert_eq!(s.leaves[4].0, window, "{mode:?}");
            for pages in [1usize, 2, 17, 511]
            {
                // One entry at each level from the root to the large leaf's.
                let (got, stop) = s.scan(window, s.top + pages, None);
                assert_eq!(got, s.leaves[4..4 + pages], "{mode:?} {pages}");
                assert_eq!(stop, window + ((pages as u64) << 12), "{mode:?} {pages}");
            }
        }
    }

    // ── Megapages ─────────────────────────────────────────────────────────────

    /// A 2 MiB-aligned frame for the windows below.
    const WINDOW_BASE: u64 = 0x1_4000_0000;
    /// A writable data leaf's bits outside the frame, as `new_page` makes
    /// them (A and D pre-set), with U.
    const DATA: u64 = VALID | READ | WRITE | ACCESSED | DIRTY | USER;

    /// The 512 leaf words of a window mapping `base` onward with `attrs`.
    fn window(base: u64, attrs: u64) -> Vec<u64>
    {
        (0..512u64)
            .map(|i| attrs | (((base + (i << 12)) >> 2) & PPN_MASK))
            .collect()
    }

    /// The window's words with each 64 KiB group a NAPOT group, as the map
    /// path leaves a window mapped in groups.
    fn napot_window(base: u64, attrs: u64) -> Vec<u64>
    {
        (0..512u64)
            .map(|i| {
                let group = base + ((i & !15) << 12);
                attrs | NAPOT | ((group >> 2) & PPN_MASK) | NAPOT_64K_PPN
            })
            .collect()
    }

    /// A way to spoil a window's leaf words, for the refusal cases.
    type Spoil = fn(&mut Vec<u64>);

    /// Set `bits` in every word of `w`.
    fn set_all(w: &mut [u64], bits: u64)
    {
        for e in w
        {
            *e |= bits;
        }
    }

    fn promote(words: &[u64]) -> Option<u64>
    {
        large_leaf_of(|i| words[i])
    }

    fn megapage(attrs: u64) -> u64
    {
        attrs | ((WINDOW_BASE >> 2) & PPN_MASK)
    }

    // The defects caught: a megapage that drops a bit of the window's leaves,
    // sets the wrong frame or N, or loses an A or D held by one leaf only; a
    // window of NAPOT groups, or a mix of groups and plain leaves, refused.
    #[test]
    fn a_uniform_window_is_one_megapage_holding_every_leafs_a_and_d()
    {
        let clean = DATA & !ACCESSED & !DIRTY;
        let mut words = window(WINDOW_BASE, clean);
        assert_eq!(promote(&words), Some(megapage(clean)));
        words[300] |= DIRTY;
        words[3] |= ACCESSED;
        assert_eq!(promote(&words), Some(megapage(DATA)));
        let mut words = napot_window(WINDOW_BASE, DATA);
        assert_eq!(promote(&words), Some(megapage(DATA)));
        words[..16].copy_from_slice(&window(WINDOW_BASE, DATA)[..16]);
        assert_eq!(
            promote(&words),
            Some(megapage(DATA)),
            "a mix of groups and leaves"
        );
        let exec = (DATA | EXECUTE) & !WRITE;
        assert_eq!(promote(&window(WINDOW_BASE, exec)), Some(megapage(exec)));
    }

    // The defects caught: a promotion of a window that is not one translation
    // of PMA-typed user memory at an aligned run.
    #[test]
    fn a_window_that_is_not_one_translation_is_not_a_megapage()
    {
        let cases: [(&str, Spoil); 9] = [
            ("a hole", |w| w[17] = 0),
            ("the first page absent", |w| w[0] = 0),
            ("a gap in the frames", |w| w[300] += 1 << 10),
            ("frames out of order", |w| w.swap(2, 3)),
            ("a differing right", |w| w[5] &= !WRITE),
            ("a differing grant", |w| {
                w[511] |= super::super::encoding::PTE_GRANT_WRITE;
            }),
            ("NC", |w| set_all(w, 0b01 << 61)),
            ("IO", |w| set_all(w, PBMT_IO)),
            ("a NAPOT member with another size", |w| {
                w[40] = (w[40] & !NAPOT_PPN_FIELD) | NAPOT;
            }),
        ];
        for (what, spoil) in cases
        {
            let mut words = window(WINDOW_BASE, DATA);
            if what.starts_with("a NAPOT")
            {
                words = napot_window(WINDOW_BASE, DATA);
            }
            spoil(&mut words);
            assert_eq!(promote(&words), None, "{what}");
        }
        assert_eq!(
            promote(&window(WINDOW_BASE + (64 << 10), DATA)),
            None,
            "a base off 2 MiB alignment"
        );
        assert_eq!(
            promote(&window(WINDOW_BASE, DATA & !USER)),
            None,
            "a supervisor window"
        );
        assert_eq!(
            promote(&window(WINDOW_BASE, VALID | USER)),
            None,
            "a table pointer"
        );
    }

    // The defects caught: a demotion that gives a page another frame or other
    // bits than the megapage maps it with, a NAPOT group other than the map
    // path's, or leaves that do not promote back to the same megapage.
    #[test]
    fn a_megapage_and_its_4k_leaves_round_trip()
    {
        let leaf = megapage(DATA);
        let plain: Vec<u64> = (0..512u64)
            .map(|i| large_leaf_member(leaf, i << 12))
            .collect();
        let grouped: Vec<u64> = (0..512u64)
            .map(|i| large_leaf_napot_member(leaf, i << 12))
            .collect();
        assert_eq!(plain, window(WINDOW_BASE, DATA));
        assert_eq!(grouped, napot_window(WINDOW_BASE, DATA));
        for (i, (&p, &g)) in (0u64..).zip(plain.iter().zip(&grouped))
        {
            let va = 0x7f_0020_0000 + (i << 12);
            assert_eq!(
                large_leaf_frame(leaf, va + 0x123),
                WINDOW_BASE + (i << 12),
                "page {i}"
            );
            assert_eq!(
                leaf_phys(PageTableEntry(g), va),
                PageTableEntry(p).phys_addr(),
                "page {i}"
            );
        }
        for chunk in grouped.chunks(16)
        {
            let group: [u64; 16] = chunk.try_into().unwrap_or([0; 16]);
            let first = PageTableEntry(chunk[0]).phys_addr() & !0xFFFF;
            let plain_group: [u64; 16] =
                core::array::from_fn(|i| DATA | (((first + ((i as u64) << 12)) >> 2) & PPN_MASK));
            assert_eq!(
                napot_template(&plain_group).map(|t| t | (DATA & MEMBER_OWN)),
                Some(group[0])
            );
        }
        assert_eq!(promote(&plain), Some(leaf));
        assert_eq!(promote(&grouped), Some(leaf));
        assert!(is_user_large_leaf(PageTableEntry(leaf)));
        assert!(!is_user_large_leaf(PageTableEntry(leaf & !USER)));
        assert!(!is_user_large_leaf(PageTableEntry(leaf & !VALID)));
        assert!(!is_user_large_leaf(PageTableEntry::new_table(WINDOW_BASE)));
    }
}
