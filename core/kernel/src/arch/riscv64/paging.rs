// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/paging.rs

//! RISC-V page-table entries, activation and invalidation, parameterized over
//! the active paging mode. `crate::mm::page_table` walks and edits the tables
//! through [`Entries`].
//!
//! # Index layout
//! The mode negotiated at boot ([`PagingMode`]: Sv39, Sv48, or Sv57) fixes
//! the level count (3, 4, or 5). Every level indexes 512 entries with 9 VA
//! bits above the 12-bit page offset; level 0 is the 4 KiB leaf tier and the
//! root sits at `levels - 1` ([`Entries`]' `root_level`).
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

pub use boot_protocol::riscv_paging::{PagingMode, next_level_boundary, vpn_index as table_index};

use crate::mm::page_table::{Directory, EntryFormat, Root, Table, find_table};
use crate::mm::paging::{LARGE_PAGE_SIZE, LeafGrant, PageFlags, PagingError, UserAccess};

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
/// `SYS_ASPACE_HARVEST`, and the fault path sets it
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
/// address space's own page-table pool ([`EntryFormat::POOLED`]). A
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
fn try_promote_napot_64k(table: &Table, virt: u64)
{
    let Some(group) = napot_group(table, virt)
    else
    {
        return;
    };
    // Every map and protect of a user page comes here, and most groups are
    // not eligible: reject on the group's first and last slots before
    // reading all 16 (a group filled in VA order completes at its last slot).
    let [first, .., last] = group;
    if [first, last]
        .iter()
        .any(|slot| slot.load(Ordering::Relaxed) & (VALID | NAPOT) != VALID)
    {
        return;
    }
    let words = group.each_ref().map(|slot| slot.load(Ordering::Relaxed));
    let Some(template) = napot_template(&words)
    else
    {
        return;
    };
    for slot in group
    {
        let _ = slot.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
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
fn install_napot_group(table: &Table, virt: u64, first_leaf: u64) -> bool
{
    debug_assert!(
        PageTableEntry(first_leaf)
            .phys_addr()
            .is_multiple_of(NAPOT_64K_BYTES)
    );
    let Some(group) = napot_group(table, virt)
    else
    {
        return false;
    };
    if group
        .iter()
        .any(|slot| slot.load(Ordering::Relaxed) & VALID != 0)
    {
        return false;
    }
    // Page `i` of the group: `ppn[3:0]` of the aligned first frame is zero,
    // so adding `i` there sets it to `i`.
    for (i, slot) in (0u64..).zip(group)
    {
        slot.store(first_leaf | i.wrapping_shl(10), Ordering::Relaxed);
    }
    core::sync::atomic::fence(Ordering::Release);
    for (i, slot) in (0u64..).zip(group)
    {
        // `ppn[3:0]` from `i` to the size encoding, and N set.
        slot.fetch_xor(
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
fn demote_napot_64k(table: &Table, virt: u64)
{
    let Some(group) = napot_group(table, virt)
    else
    {
        return;
    };
    let [first, ..] = group;
    let member = first.load(Ordering::Relaxed);
    if member & NAPOT == 0
    {
        return;
    }
    let attrs = member & !PPN_MASK & !NAPOT & !MEMBER_OWN;
    let base_pa = PageTableEntry(member).phys_addr() & !0xF000;
    for (slot, pa) in group.iter().zip((base_pa..).step_by(4096))
    {
        let page = attrs | ((pa >> 2) & PPN_MASK);
        let _ = slot.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            Some((cur & MEMBER_OWN) | page)
        });
    }
    // Every slot is a page of its own now, so no hart records an access on
    // another alias any more (a Svadu update of a word that changed walks
    // again); under `pt_lock` only A and D change meanwhile, so OR-ing them
    // in keeps every other bit.
    let group_bits = group.iter().fold(0, |bits, slot| {
        bits | (slot.load(Ordering::Relaxed) & MEMBER_OWN)
    });
    for slot in group
    {
        slot.fetch_or(group_bits, Ordering::Relaxed);
    }
}

/// Whether any member of the NAPOT group holding `virt`'s leaf has its A
/// bit set: the accessed state of each page of the group, since a hart may
/// set A on any alias of the page it accessed.
fn napot_group_accessed(table: &Table, virt: u64) -> bool
{
    // Every member is read whatever the others hold: a group no member of which
    // was accessed, the one a harvest walks most, then costs no branch a member.
    napot_group(table, virt).is_some_and(|group| {
        group
            .iter()
            .fold(0, |bits, slot| bits | slot.load(Ordering::Relaxed))
            & ACCESSED
            != 0
    })
}

/// Set `bits` (A, or A and D) on every alias of the NAPOT group holding
/// `virt`, whose member word is `member`: each slot by one compare-and-swap
/// loop that skips a slot no longer an alias of the group (its word differs
/// from `member` outside [`MEMBER_OWN`], since a writer under `pt_lock`
/// demoted or replaced it meanwhile) and a slot that already holds `bits`.
fn napot_set_bits(table: &Table, virt: u64, member: u64, bits: u64)
{
    let Some(group) = napot_group(table, virt)
    else
    {
        return;
    };
    let alias = member & !MEMBER_OWN;
    for slot in group
    {
        let _ = slot.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
            (cur & !MEMBER_OWN == alias && cur & bits != bits).then_some(cur | bits)
        });
    }
}

/// Bytes a NAPOT group maps.
const NAPOT_64K_BYTES: u64 = (NAPOT_64K_PAGES as u64) * 4096;

/// The aligned 16-slot NAPOT group of the leaf table `table` that holds
/// `virt`'s leaf. A table is 32 whole groups and a leaf index is below 512, so
/// this is never `None`.
#[inline]
fn napot_group(table: &Table, virt: u64) -> Option<&[AtomicU64; NAPOT_64K_PAGES]>
{
    let (groups, _) = table.slots().as_chunks::<NAPOT_64K_PAGES>();
    groups.get(table_index(0, virt) / NAPOT_64K_PAGES)
}

// ── Large user leaves ─────────────────────────────────────────────────────────
// A 2 MiB-aligned window whose 512 user leaves map one 2 MiB-aligned run of
// frames with the same bits is held as one level-1 leaf (a megapage): a cache
// of the 512 translations, which every operation reads and changes as those
// leaves. Promotion, demotion and their invariants are in
// core/kernel/docs/memory-internals.md § Large Leaves.

// ── Entry format ──────────────────────────────────────────────────────────────

/// The RISC-V entry format (core/kernel/docs/arch-interface.md § `paging`). The
/// groups are the 64 KiB NAPOT groups above.
pub struct Entries;

/// The PPN field that names `phys`.
#[inline]
const fn ppn(phys: u64) -> u64
{
    (phys >> 2) & PPN_MASK
}

/// The word of a member of the 64 KiB NAPOT group that holds the frame `phys`,
/// with the bits `attrs`: the same word for every page of the group.
#[inline]
const fn napot_member(attrs: u64, phys: u64) -> u64
{
    attrs | NAPOT | ppn(phys & !(NAPOT_64K_BYTES - 1)) | NAPOT_64K_PPN
}

impl EntryFormat for Entries
{
    const ACCESSED: u64 = ACCESSED;
    const OWN: u64 = MEMBER_OWN;
    const POOLED: u64 = POOLED_TABLE;
    const GROUP_PAGES: usize = NAPOT_64K_PAGES;

    // A mode has three to five levels, so the subtraction never saturates.
    #[inline]
    fn root_level() -> usize
    {
        paging_mode().levels().saturating_sub(1)
    }

    fn user_half_end() -> u64
    {
        user_va_top()
    }

    #[inline]
    fn is_present(word: u64) -> bool
    {
        word & VALID != 0
    }

    // An entry above level 0 with R, W and X clear names a table.
    #[inline]
    fn directory(word: u64, _level: usize) -> Directory
    {
        if word & VALID == 0
        {
            Directory::Absent
        }
        else if word & LEAF_BITS == 0
        {
            Directory::Table(Self::phys(word))
        }
        else
        {
            Directory::Leaf
        }
    }

    #[inline]
    fn phys(word: u64) -> u64
    {
        PageTableEntry(word).phys_addr()
    }

    fn table(phys: u64) -> u64
    {
        PageTableEntry::new_table(phys).0
    }

    // A, D and U are reserved in a non-leaf entry, so it carries none.
    fn user_table(phys: u64) -> u64
    {
        Self::table(phys)
    }

    fn page(phys: u64, flags: PageFlags) -> u64
    {
        PageTableEntry::new_page(phys, flags).0
    }

    fn large_page(phys: u64, flags: PageFlags) -> u64
    {
        PageTableEntry::new_large_page(phys, flags).0
    }

    #[inline]
    fn user_page(phys: u64, flags: PageFlags, grant: LeafGrant) -> u64
    {
        PageTableEntry::new_page(phys, flags).0 | USER | super::encoding::grant_bits(grant)
    }

    #[inline]
    fn protected(prior: u64, flags: PageFlags) -> Result<u64, PagingError>
    {
        let new = PageTableEntry::new_page(Self::phys(prior), flags).0 | USER;
        super::encoding::protected_leaf(prior, new)
    }

    // Each access class checks its own bit: R (load), W (store), X (fetch).
    #[inline]
    fn allows_all_of(new: u64, prior: u64) -> bool
    {
        prior & LEAF_BITS & !new == 0
    }

    // A valid user leaf of the PMA memory type (PBMT clear, write-back).
    fn window_attrs(first: u64) -> Option<u64>
    {
        (first & (VALID | USER | PBMT_MASK) == VALID | USER && first & LEAF_BITS != 0)
            .then_some(first & !PPN_MASK & !MEMBER_OWN & !NAPOT)
    }

    // A NAPOT member stands for its own page of the 64 KiB group that holds
    // `phys`; one of another size stands for no page here.
    #[inline]
    fn maps_alike(word: u64, attrs: u64, phys: u64) -> bool
    {
        let leaf = if word & NAPOT == 0
        {
            attrs | ppn(phys)
        }
        else
        {
            napot_member(attrs, phys)
        };
        word & !MEMBER_OWN == leaf
    }

    fn large_leaf(attrs: u64, phys: u64) -> u64
    {
        attrs | ppn(phys)
    }

    #[inline]
    fn own_bits(_leaf: u64, bits: u64) -> u64
    {
        bits & MEMBER_OWN
    }

    #[inline]
    fn is_user_large_leaf(word: u64) -> bool
    {
        word & (VALID | USER) == VALID | USER && word & LEAF_BITS != 0
    }

    #[inline]
    fn large_leaf_frame(leaf: u64, va: u64) -> u64
    {
        Self::phys(leaf) | (va & (LARGE_PAGE_SIZE - 1) & !0xFFF)
    }

    #[inline]
    fn large_leaf_member(leaf: u64, va: u64) -> u64
    {
        (leaf & !PPN_MASK) | ppn(Self::large_leaf_frame(leaf, va))
    }

    // Every group of a megapage is eligible for NAPOT ([`napot_template`]), so
    // the demoted table holds what the map path would have left.
    #[inline]
    fn demoted_member(leaf: u64, va: u64) -> u64
    {
        napot_member(leaf & !PPN_MASK, Self::large_leaf_frame(leaf, va))
    }

    // A member repurposes `ppn[3:0]` as the size encoding, so PA bits \[15:12\]
    // come from the VA instead.
    #[inline]
    fn frame(word: u64, va: u64) -> u64
    {
        let phys = Self::phys(word);
        if word & NAPOT == 0
        {
            phys
        }
        else
        {
            (phys & !0xF000) | (va & 0xF000)
        }
    }

    #[inline]
    fn is_grouped(word: u64) -> bool
    {
        word & NAPOT != 0
    }

    fn part_group(table: &Table, va: u64)
    {
        demote_napot_64k(table, va);
    }

    #[inline]
    fn join_group(table: &Table, va: u64, phys: u64)
    {
        if napot_congruent(va, phys)
        {
            try_promote_napot_64k(table, va);
        }
    }

    fn install_group(table: &Table, va: u64, first: u64) -> bool
    {
        install_napot_group(table, va, first)
    }

    #[inline]
    fn is_accessed(table: &Table, va: u64, word: u64) -> bool
    {
        // One test decides a present leaf that is not a NAPOT member.
        match word & (VALID | ACCESSED | NAPOT)
        {
            w if w == VALID | ACCESSED => true,
            w if w & (VALID | NAPOT) == VALID | NAPOT =>
            {
                w & ACCESSED != 0 || napot_group_accessed(table, va)
            }
            _ => false,
        }
    }
}

// ── Hardware operations ───────────────────────────────────────────────────────

// The host tests' machine stands in for it.
#[cfg(test)]
pub use crate::host::arch::write_satp_no_fence;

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

    // SAFETY: the kernel root installed in Phase 3 is never freed, and the
    // direct map reaches it.
    let root = unsafe { Root::at(root_va) };
    // SAFETY: as above, for the tables under it. Relaxed: only the boot CPU
    // edits this part of the tree.
    let table = unsafe { find_table(root, virt, 0, Ordering::Relaxed, phys_to_virt) };
    let Some(table) = table
    else
    {
        return;
    };
    table.slot(0, virt).store(0, Ordering::Relaxed);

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

pub use super::encoding::KernelAccess;

/// Whether an S-mode load or store fault at the kernel address `va` can be
/// stale: the kernel's tables map `va` with a 4 KiB leaf that permits the
/// access. A page fault then met the invalid entry a closed direct-map hole
/// (`mm::stack_guard::close`) left in this hart's TLB, and resolves on retry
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
    // A racing edit at worst makes the entry read stale, and a wrong `true`
    // faults again on retry into the same check.
    va >> 63 == 1
        && crate::mm::stack_guard::page_entry(va)
            .is_some_and(|leaf| super::encoding::kernel_leaf_permits(leaf, access))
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

/// The access a user leaf PTE (from `UserTables::translate`) grants, or
/// `None` when it is not valid or not user-accessible: R, W and X as they are,
/// and `cache` the memory type its PBMT selects (the decoder is
/// `encoding::user_leaf_flags`).
pub fn user_leaf_flags(pte: u64) -> Option<PageFlags>
{
    super::encoding::user_leaf_flags(pte)
}

/// The [`LeafGrant`] a user leaf PTE (from `UserTables::translate`) records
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
/// the replaced table are folded into the megapage
/// (`UserTables::finish_promotion`).
///
/// # Safety
/// Must run in S-mode in the faulting thread's context, i.e. before `satp` has
/// been changed by a context switch, with SIE clear.
#[cfg(not(test))]
pub unsafe fn user_fault_is_spurious(va: u64, access: UserAccess) -> bool
{
    use crate::mm::paging::phys_to_virt;

    // SAFETY: S-mode; reads satp to recover the active page-table root.
    let root = unsafe { read_root_phys() };
    // SAFETY: the active root is a live table, reached through the direct map.
    let root = unsafe { Root::at(phys_to_virt(root)) };
    // SAFETY: the active root's tables stay allocated while this hart, with SIE
    // clear, runs the space (above). Acquire: no lock is held, and a table a
    // writer linked meanwhile is read after its entries.
    let Some(directory) = (unsafe { find_table(root, va, 1, Ordering::Acquire, phys_to_virt) })
    else
    {
        return false;
    };
    let parent = directory.slot(1, va);
    let parent_word = parent.load(Ordering::Acquire);
    let phys = match Entries::directory(parent_word, 1)
    {
        Directory::Table(phys) => phys,
        Directory::Leaf if Entries::is_user_large_leaf(parent_word) =>
        {
            return set_leaf_bits(parent, parent_word, access);
        }
        Directory::Leaf | Directory::Absent => return false,
    };
    // SAFETY: a present non-leaf entry names a live leaf table, which stays
    // allocated while this hart, with SIE clear, runs the space (above).
    let table = unsafe { Table::at(phys_to_virt(phys)) };
    let slot = table.slot(0, va);
    let word = slot.load(Ordering::Relaxed);
    if word & NAPOT != 0 && pte_permits_user_access(word, access)
    {
        // The hart may have read any alias of the group for this page, so the
        // faulting slot's own A and D do not show whether the alias it read
        // lacked them: set the bits on every alias that lacks them.
        napot_set_bits(table, va, word, access_bits(access));
        return true;
    }
    set_leaf_bits(slot, word, access)
}

/// Set the A and D bits `access` needs in `slot`, which held the leaf `word`,
/// where it lacks them: whether the leaf permits the access. A failed swap
/// means the entry changed, and the retried access evaluates it again.
#[cfg(not(test))]
fn set_leaf_bits(slot: &AtomicU64, word: u64, access: UserAccess) -> bool
{
    if !pte_permits_user_access(word, access)
    {
        return false;
    }
    if let Some(updated) = svade_update(word, access)
    {
        let _ = slot.compare_exchange(word, updated, Ordering::Relaxed, Ordering::Relaxed);
    }
    true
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
    use crate::mm::page_table::large_leaf_of;

    // ── PTE construction ──────────────────────────────────────────────────────

    #[test]
    fn new_table_sets_valid_clears_rwx()
    {
        let pte = PageTableEntry::new_table(0x1000);
        assert!(Entries::is_present(pte.0));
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
        assert!(Entries::is_present(pte.0));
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
        assert!(Entries::is_present(pte.0));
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

    /// Run `op` on a table that holds `words`, and write back what it leaves.
    fn on<R>(words: &mut [PageTableEntry; 512], op: impl FnOnce(&Table) -> R) -> R
    {
        let table = Table::of(&words.map(|e| e.0));
        let result = op(&table);
        for (entry, word) in words.iter_mut().zip(table.words())
        {
            *entry = PageTableEntry(word);
        }
        result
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
        on(&mut promoted, |t| try_promote_napot_64k(t, va_at(16)));
        let mut t = [PageTableEntry(0); 512];
        let first = PageTableEntry::new_page(0x1_0000, RAM_FLAGS).0;
        assert!(on(&mut t, |t| install_napot_group(t, va_at(20), first)));
        assert!(t.iter().zip(&promoted).all(|(a, b)| a.0 == b.0));

        let mut busy = [PageTableEntry(0); 512];
        busy[25] = PageTableEntry::new_page(0x9000, RAM_FLAGS);
        let before = busy;
        assert!(!on(&mut busy, |t| install_napot_group(t, va_at(16), first)));
        assert!(busy.iter().zip(&before).all(|(a, b)| a.0 == b.0));
    }

    #[test]
    fn napot_promotion_encodes_group()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, MMIO_FLAGS);
        on(&mut t, |t| try_promote_napot_64k(t, va_at(20)));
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
        on(&mut t, |t| try_promote_napot_64k(t, va_at(0)));
        for (i, entry) in t.iter().enumerate().take(16)
        {
            assert_eq!(
                Entries::frame(entry.0, va_at(i)),
                0x1_0000 + i as u64 * 4096
            );
        }
    }

    #[test]
    fn napot_demotion_round_trips()
    {
        let original = table_with_run(48, 16, 0x3_0000, MMIO_FLAGS);
        let mut t = original;
        on(&mut t, |t| try_promote_napot_64k(t, va_at(48)));
        assert_ne!(t[48].0 & NAPOT, 0);
        on(&mut t, |t| demote_napot_64k(t, va_at(50)));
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
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
        assert_ne!(t[16].0 & NAPOT, 0);
        assert_eq!(t[16].0 & PBMT_MASK, 0);
        for (i, entry) in t.iter().enumerate().skip(16).take(16)
        {
            assert_eq!(entry.0, t[16].0);
            assert_eq!(
                Entries::frame(entry.0, va_at(i)),
                0x1_0000 + (i as u64 - 16) * 4096
            );
        }
        on(&mut t, |t| demote_napot_64k(t, va_at(30)));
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
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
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
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
        assert_ne!(t[16].0 & NAPOT, 0);
        for i in 16..32
        {
            assert_eq!(t[i].0 & MEMBER_OWN, original[i].0 & MEMBER_OWN);
            assert_eq!(t[i].0 & !MEMBER_OWN, t[16].0 & !MEMBER_OWN);
        }
        on(&mut t, |t| demote_napot_64k(t, va_at(16)));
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
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
        for entry in &mut t[16..32]
        {
            entry.0 &= !(ACCESSED | DIRTY);
        }
        t[25].0 |= ACCESSED | DIRTY;
        on(&mut t, |t| demote_napot_64k(t, va_at(16)));
        for entry in &t[16..32]
        {
            assert_eq!(entry.0 & NAPOT, 0);
            assert_eq!(entry.0 & MEMBER_OWN, ACCESSED | DIRTY);
        }
    }

    // Defect caught: a member read as not accessed because the hart set A on
    // another alias of the group.
    #[test]
    fn napot_group_reads_accessed_when_any_member_has_accessed()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
        for entry in &mut t[16..32]
        {
            entry.0 &= !ACCESSED;
        }
        assert!(!on(&mut t, |t| napot_group_accessed(t, va_at(18))));
        t[29].0 |= ACCESSED;
        assert!(on(&mut t, |t| napot_group_accessed(t, va_at(18))));
    }

    // Defect caught: the fault path set A on the faulting slot alone, so a
    // hart that reads another alias lacking A faults on every retry.
    #[test]
    fn napot_set_bits_sets_every_alias()
    {
        let mut t = table_with_run(16, 16, 0x1_0000, RAM_FLAGS);
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
        for entry in &mut t[16..32]
        {
            entry.0 &= !(ACCESSED | DIRTY);
        }
        let member = t[20].0;
        on(&mut t, |t| {
            napot_set_bits(t, va_at(20), member, ACCESSED | DIRTY);
        });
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
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
        for entry in &mut t[16..32]
        {
            entry.0 &= !ACCESSED;
        }
        let member = t[16].0;
        let replaced = PageTableEntry::new_page(0x9_0000, RAM_FLAGS).0 & !ACCESSED;
        t[21] = PageTableEntry(replaced);
        on(&mut t, |t| napot_set_bits(t, va_at(16), member, ACCESSED));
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
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
        assert_eq!(t[16].0, before);
        assert_eq!(t[16].0 & NAPOT, 0);
    }

    #[test]
    fn napot_promotion_refused_for_partial_group()
    {
        let mut t = table_with_run(16, 15, 0x1_0000, MMIO_FLAGS);
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
        assert_eq!(t[16].0 & NAPOT, 0);
    }

    #[test]
    fn napot_promotion_refused_for_unaligned_phys_base()
    {
        // Contiguous but starting at a non-64 KiB-aligned PA.
        let mut t = table_with_run(16, 16, 0x1_1000, MMIO_FLAGS);
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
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
        on(&mut t, |t| try_promote_napot_64k(t, va_at(16)));
        assert_eq!(t[16].0 & NAPOT, 0);
    }

    #[test]
    fn phys_addr_roundtrip()
    {
        let pa: u64 = 0x8020_0000;
        let pte = PageTableEntry::new_table(pa);
        assert_eq!(pte.phys_addr(), pa);
    }

    // ── VA index extraction ───────────────────────────────────────────────────

    const ALL_MODES: [PagingMode; 3] = [PagingMode::Sv39, PagingMode::Sv48, PagingMode::Sv57];

    #[test]
    fn kernel_half_base_root_index_is_256_in_every_mode()
    {
        for mode in ALL_MODES
        {
            let top = mode.levels() - 1;
            assert_eq!(table_index(top, mode.kernel_va_base()), 256);
            for level in 0..top
            {
                assert_eq!(table_index(level, mode.kernel_va_base()), 0);
            }
        }
        // The direct map sits at the active mode's kernel-half base
        // (host-test default: Sv48).
        assert_eq!(table_index(3, crate::mm::paging::direct_map_base()), 256);
    }

    #[test]
    fn kernel_image_base_root_index_per_mode()
    {
        // The kernel links at the top-2-GiB VA, canonical in every mode.
        let kv: u64 = 0xFFFF_FFFF_8000_0000;
        assert_eq!(table_index(PagingMode::Sv39.levels() - 1, kv), 510);
        assert_eq!(table_index(PagingMode::Sv48.levels() - 1, kv), 511);
        assert_eq!(table_index(PagingMode::Sv57.levels() - 1, kv), 511);
        assert_eq!(table_index(1, kv), 0);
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

    // ── Megapages ─────────────────────────────────────────────────────────────

    /// The NAPOT size field, `ppn[3:0]`, in PTE bit position.
    const NAPOT_PPN_FIELD: u64 = 0xF << 10;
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
        large_leaf_of(&Table::of(words))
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
            .map(|i| Entries::large_leaf_member(leaf, i << 12))
            .collect();
        let grouped: Vec<u64> = (0..512u64)
            .map(|i| Entries::demoted_member(leaf, i << 12))
            .collect();
        assert_eq!(plain, window(WINDOW_BASE, DATA));
        assert_eq!(grouped, napot_window(WINDOW_BASE, DATA));
        for (i, (&p, &g)) in (0u64..).zip(plain.iter().zip(&grouped))
        {
            let va = 0x7f_0020_0000 + (i << 12);
            assert_eq!(
                Entries::large_leaf_frame(leaf, va + 0x123),
                WINDOW_BASE + (i << 12),
                "page {i}"
            );
            assert_eq!(
                Entries::frame(g, va),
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
        assert!(Entries::is_user_large_leaf(leaf));
        assert!(!Entries::is_user_large_leaf(leaf & !USER));
        assert!(!Entries::is_user_large_leaf(leaf & !VALID));
        assert!(!Entries::is_user_large_leaf(
            PageTableEntry::new_table(WINDOW_BASE).0
        ));
    }
}
