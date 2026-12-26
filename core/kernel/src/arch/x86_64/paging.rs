// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/paging.rs

//! x86-64 page table operations at the boot paging depth: four levels
//! (PML4 → PDPT → PD → PT) or, under `CR4.LA57`, five (a PML5 above them).
//!
//! The bootloader negotiates the depth and hands the kernel a running
//! translation regime; [`init_paging_mode`] recovers it from `CR4.LA57` at
//! entry, as the riscv64 layer recovers its mode from `satp`, and every walk
//! below starts at the root level that depth implies, so one kernel binary
//! supports both depths.
//!
//! [`map_page`] and [`map_large_page`] (kernel page-table construction) draw
//! intermediate frames from the [`PoolState`] the caller supplies: the
//! BSS-resident seed, reached through the kernel image, then the Phase 3 carve
//! of RAM, reached through the direct map; [`PoolState::phys_to_virt`]
//! resolves a frame of either. The user-mapping functions
//! draw them from `crate::mm::kernel_pt_pool` ([`map_user_page`]) or the
//! address space's growth pool ([`map_user_page_pooled`]).
//!
//! # Index layout (level n reads VA bits \[20 + 9n : 12 + 9n\])
//! - Level 4: bits \[56:48\] → PML5 index (512 entries × 256 TiB each; 5-level only)
//! - Level 3: bits \[47:39\] → PML4 index (512 entries × 512 GiB each)
//! - Level 2: bits \[38:30\] → PDPT index (512 entries × 1 GiB each)
//! - Level 1: bits \[29:21\] → PD index   (512 entries × 2 MiB each)
//! - Level 0: bits \[20:12\] → PT index   (512 entries × 4 KiB each)

#![expect(
    clippy::similar_names,
    reason = "root_va/root_pa and repeated e shadowing are intentional page-table idioms"
)]

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

pub use boot_protocol::x86_paging::PagingDepth;
use boot_protocol::x86_paging::next_level_boundary;
use boot_protocol::x86_paging::table_index;

use crate::mm::paging::{
    CacheMode, EmptyTables, LeafGrant, PageFlags, PagingError, PoolState, UserAccess,
};

// ── PTE bit constants ─────────────────────────────────────────────────────────

/// Entry is valid; must be set for all live entries.
const PRESENT: u64 = 1 << 0;
/// Read/Write — 1 allows writes, 0 makes the mapping read-only.
const WRITABLE: u64 = 1 << 1;
/// User/Supervisor — 1 makes the entry reachable from ring 3; a user page needs
/// it in its leaf and in every table entry on the walk to it.
const USER: u64 = 1 << 2;
/// Page Write-Through — alone it selects PAT entry 1, write-through (WT); with
/// PCD, PAT entry 3, strong uncacheable (UC), under the power-on PAT layout
/// that `cpu::establish_memory_types` holds every CPU to.
const PWT: u64 = 1 << 3;
/// Page Cache Disable — with PWT clear it selects UC- (PAT entry 2); combined
/// with PWT it selects strong UC (PAT entry 3) under the power-on PAT layout.
const PCD: u64 = 1 << 4;
/// Accessed (A) — the processor sets it on the first access through a leaf;
/// the kernel pre-sets it in every leaf it builds, as on RISC-V, so a leaf the
/// kernel installs or rewrites reads accessed until `SYS_ASPACE_HARVEST`
/// clears it ([`clear_user_accessed`]).
const ACCESSED: u64 = 1 << 5;
/// Dirty — set by the processor on a write through a leaf; with R/W clear it
/// marks a shadow-stack page while `CR4.CET` is set.
const DIRTY: u64 = 1 << 6;
/// Page Size (PS) — set in a PDE/PDPTE to make it a large-page leaf.
const LARGE_PAGE: u64 = 1 << 7;
/// No-Execute — blocks instruction fetch; requires `IA32_EFER.NXE` = 1.
const NO_EXECUTE: u64 = 1 << 63;
/// Software bit (AVL, ignored by hardware in every entry type) that
/// `user_walk_or_alloc_pooled` sets in a table-pointer entry whose table frame
/// came from the address space's own page-table pool; `unmap_user_region_pooled`
/// gates reclamation on it, and only a window whose leaf table carries it is
/// promoted to a large leaf ([`promote_user_window`]). No leaf sets it. See
/// [memory-internals.md](../../../docs/memory-internals.md) § Page Table Node
/// Ownership.
const POOLED_TABLE: u64 = 1 << 9;
/// Software bit of a user 4 KiB leaf: its [`LeafGrant`] holds write. Bits
/// \[58:52\] of a PTE are ignored by the processor, and \[62:59\] too while
/// `CR4.PKE` is clear, which the kernel ensures on every CPU
/// (`cpu::enable_smep_smap`), in a 4 KiB leaf and a 2 MiB leaf alike, so a
/// user large leaf carries the grant of the leaves it stands for. See
/// [memory-internals.md](../../../docs/memory-internals.md) § Leaf Grant.
const GRANT_WRITE: u64 = 1 << 52;
/// Software bit of a user 4 KiB leaf: its [`LeafGrant`] holds execute
/// (as [`GRANT_WRITE`]).
const GRANT_EXECUTE: u64 = 1 << 53;
/// Mask extracting the physical page number from bits \[51:12\].
const PHYS_MASK: u64 = 0x000F_FFFF_FFFF_F000;
/// Pages one 2 MiB large leaf maps: a whole leaf table's worth.
const LARGE_LEAF_PAGES: usize = 512;
/// Bytes one 2 MiB large leaf maps.
const LARGE_LEAF_BYTES: u64 = 0x20_0000;
/// The bits each 4 KiB leaf of a window holds as its own while the window is
/// one large leaf: A and D, which the processor sets per leaf. Every other bit
/// outside the frame is the window's.
const LEAF_OWN: u64 = ACCESSED | DIRTY;

/// The PWT and PCD bits of a leaf of memory type `cache`, under the power-on
/// PAT layout (`cpu::establish_memory_types`): none for write-back (entry 0),
/// PWT for write-through (entry 1), and PCD|PWT for strong uncacheable
/// (entry 3), which MMIO mappings need.
const fn memory_type_bits(cache: CacheMode) -> u64
{
    match cache
    {
        CacheMode::WriteBack => 0,
        CacheMode::WriteThrough => PWT,
        CacheMode::Uncacheable => PCD | PWT,
    }
}

/// The memory type a leaf's PWT and PCD bits select under the power-on PAT
/// layout: PCD set, with PWT (UC) or without (UC-), is uncacheable.
const fn memory_type_of(pte: u64) -> CacheMode
{
    if pte & PCD != 0
    {
        CacheMode::Uncacheable
    }
    else if pte & PWT != 0
    {
        CacheMode::WriteThrough
    }
    else
    {
        CacheMode::WriteBack
    }
}

// ── PageTableEntry ────────────────────────────────────────────────────────────

/// A 64-bit x86-64 page table entry (PML5E, PML4E, PDPTE, PDE, or PTE).
///
/// Transparent newtype over `u64`. Methods cover the three entry kinds:
/// table pointer, 4 KiB leaf page, and 2 MiB large-page leaf.
#[derive(Clone, Copy, Default)]
#[repr(transparent)]
pub struct PageTableEntry(pub u64);

#[expect(
    clippy::verbose_bit_mask,
    reason = "`phys & 0xFFF == 0` is the idiomatic alignment assertion form; the \
              `trailing_zeros()` alternative is less readable for power-of-2 alignment checks"
)]
impl PageTableEntry
{
    /// Construct a non-leaf (table pointer) entry pointing to `phys`.
    ///
    /// Sets P=1 and R/W=1 so the subordinate table is always writable.
    /// Clears NX so executable pages in the subtree are reachable.
    /// `phys` must be 4 KiB-aligned.
    pub fn new_table(phys: u64) -> Self
    {
        debug_assert!(phys & 0xFFF == 0, "table PA not 4 KiB-aligned");
        Self(PRESENT | WRITABLE | (phys & PHYS_MASK))
    }

    /// Construct a 4 KiB leaf page entry with `flags`.
    ///
    /// `phys` must be 4 KiB-aligned. `readable` has no effect on x86-64
    /// (all present entries are readable); included for cross-arch symmetry.
    pub fn new_page(phys: u64, flags: PageFlags) -> Self
    {
        debug_assert!(phys & 0xFFF == 0, "page PA not 4 KiB-aligned");
        let mut bits = PRESENT | ACCESSED | (phys & PHYS_MASK);
        if flags.writable
        {
            bits |= WRITABLE;
        }
        if !flags.executable
        {
            bits |= NO_EXECUTE;
        }
        bits |= memory_type_bits(flags.cache);
        Self(bits)
    }

    /// Construct a 4 KiB supervisor shadow-stack leaf for `phys`: present,
    /// R/W clear and Dirty set (the shadow-stack encoding while `CR4.CET` is
    /// set), accessed as every leaf the kernel builds, supervisor-only, never
    /// executable, write-back. Ordinary stores fault on it; `CALL`, the
    /// shadow-stack instructions and event delivery write it. Every table
    /// entry above it on the walk keeps R/W set ([`Self::new_table`]), which
    /// the encoding requires.
    pub fn new_shadow_stack_page(phys: u64) -> Self
    {
        debug_assert!(phys & 0xFFF == 0, "page PA not 4 KiB-aligned");
        Self(PRESENT | ACCESSED | DIRTY | NO_EXECUTE | (phys & PHYS_MASK))
    }

    /// Construct a 2 MiB large-page entry (PS bit set in a PDE) with `flags`.
    ///
    /// `phys` must be 2 MiB-aligned.
    pub fn new_large_page(phys: u64, flags: PageFlags) -> Self
    {
        debug_assert!(phys & 0x1F_FFFF == 0, "large page PA not 2 MiB-aligned");
        let mut bits = PRESENT | ACCESSED | LARGE_PAGE | (phys & PHYS_MASK);
        if flags.writable
        {
            bits |= WRITABLE;
        }
        if !flags.executable
        {
            bits |= NO_EXECUTE;
        }
        // A large leaf's PAT bit is bit 12, which stays clear, so PCD and PWT
        // select the same entries as in a 4 KiB leaf.
        bits |= memory_type_bits(flags.cache);
        Self(bits)
    }

    /// Return the physical address encoded in this entry (bits \[51:12\] × 4 KiB).
    pub fn phys_addr(self) -> u64
    {
        self.0 & PHYS_MASK
    }

    /// Return `true` if the Present bit is set.
    pub fn is_present(self) -> bool
    {
        self.0 & PRESENT != 0
    }
}

// ── Entry classification ───────────────────────────────────────────────────────

/// Whether `e`, an entry of a table at `level`, names a child table: it is
/// present and is not a large-page leaf (PS set in a PDPTE, level 2, or a
/// PDE, level 1). PML4 and PML5 entries have no PS bit.
fn names_table(e: PageTableEntry, level: usize) -> bool
{
    e.is_present() && (level > 2 || e.0 & LARGE_PAGE == 0)
}

// ── Large user leaves ─────────────────────────────────────────────────────────
// A 2 MiB-aligned window whose 512 user leaves map one 2 MiB-aligned run of
// frames with the same bits is held as one PD leaf (PS set): a cache of the
// 512 translations, which every operation reads and changes as those leaves.
// Promotion, demotion and their invariants are in
// core/kernel/docs/memory-internals.md § Large Leaves.

/// Whether `e`, a PD entry, is a 2 MiB user leaf: present, with PS and U set.
/// The user mapping path makes no other leaf above a PT.
fn is_user_large_leaf(e: PageTableEntry) -> bool
{
    e.0 & (PRESENT | LARGE_PAGE | USER) == PRESENT | LARGE_PAGE | USER
}

/// The A and D of `bits` a leaf with the bits `attrs` may hold: A, and D only
/// when the leaf is writable. A read-only leaf with D set is the shadow-stack
/// encoding while `CR4.CET` is set, which no user leaf may take.
fn leaf_own_bits(attrs: u64, bits: u64) -> u64
{
    if attrs & WRITABLE != 0
    {
        bits & LEAF_OWN
    }
    else
    {
        bits & ACCESSED
    }
}

/// The 2 MiB user leaf that stands for the 512 4 KiB leaf words of a window,
/// `word(i)` being slot `i`'s, or `None` when they are not one translation:
/// each a present user leaf, never executable (NX set), write-back (PWT, PCD
/// and the 4 KiB PAT bit clear), with the same bits outside the frame and
/// [`LEAF_OWN`], and frames contiguous from a 2 MiB-aligned base. The leaf
/// holds the A and D any word holds ([`leaf_own_bits`]).
fn large_leaf_of(mut word: impl FnMut(usize) -> u64) -> Option<u64>
{
    /// The bits of the first word that decide it alone.
    const DECIDING: u64 = PRESENT | USER | NO_EXECUTE | PWT | PCD | LARGE_PAGE;
    let first = word(0);
    if first & DECIDING != PRESENT | USER | NO_EXECUTE
    {
        return None;
    }
    let base = first & PHYS_MASK;
    if base & (LARGE_LEAF_BYTES - 1) != 0
    {
        return None;
    }
    let attrs = first & !PHYS_MASK & !LEAF_OWN;
    let mut own = 0;
    for (i, pa) in (0..LARGE_LEAF_PAGES).zip((base..).step_by(4096))
    {
        let e = word(i);
        if e & !PHYS_MASK & !LEAF_OWN != attrs || e & PHYS_MASK != pa
        {
            return None;
        }
        own |= e;
    }
    Some(attrs | leaf_own_bits(attrs, own) | LARGE_PAGE | base)
}

/// The frame the 2 MiB leaf `leaf` maps at `va`, an address of its window.
fn large_leaf_frame(leaf: u64, va: u64) -> u64
{
    (leaf & PHYS_MASK & !(LARGE_LEAF_BYTES - 1)) | (va & (LARGE_LEAF_BYTES - 1) & PHYS_MASK)
}

/// The 4 KiB leaf the 2 MiB user leaf `leaf` stands for at `va`, an address
/// of its window: the leaf's bits with PS clear, at [`large_leaf_frame`].
/// Every reader that reports a page of a large leaf reports this word, so it
/// sees the leaf the page would have without the promotion.
fn large_leaf_member(leaf: u64, va: u64) -> u64
{
    (leaf & !PHYS_MASK & !LARGE_PAGE) | large_leaf_frame(leaf, va)
}

// ── Table frame access ────────────────────────────────────────────────────────

/// Reinterpret a 4 KiB pool frame as an array of 512 PTEs.
///
/// # Safety
/// `frame_va` must be the virtual address of a valid, writable, 4 KiB-aligned
/// pool frame. No other mutable reference to the same frame may exist.
unsafe fn table_at(frame_va: u64) -> &'static mut [PageTableEntry; 512]
{
    // SAFETY: per the caller contract, frame_va is the VA (direct-map or boot-pool)
    // of a valid, writable, 4 KiB-aligned page-table frame with no other live
    // mutable reference.
    unsafe { &mut *(frame_va as *mut [PageTableEntry; 512]) }
}

/// The entry of `table` that `va` selects at `level`. [`table_index`] keeps
/// nine VA bits, so every index it returns names one of the 512 entries and
/// the `None` arm, which each caller sends down its own error or early
/// return, is never taken.
fn entry_mut(
    table: &mut [PageTableEntry; 512],
    level: usize,
    va: u64,
) -> Option<&mut PageTableEntry>
{
    table.get_mut(table_index(level, va))
}

/// The value of the entry of `table` that `va` selects at `level`
/// ([`entry_mut`]).
fn entry(table: &[PageTableEntry; 512], level: usize, va: u64) -> Option<PageTableEntry>
{
    table.get(table_index(level, va)).copied()
}

// ── Level descent ─────────────────────────────────────────────────────────────

/// The levels of `(stop, top]`, from `top` down: the tables a descent from a
/// table at level `top` to the table at level `stop` reads an entry of.
fn levels_above(stop: usize, top: usize) -> impl Iterator<Item = usize>
{
    (stop..=top).rev().take_while(move |&level| level > stop)
}

/// Descend from the table at `root_va` (level `top`) to the table at level
/// `stop`, resolving-or-allocating a child at each level in `(stop, top]` via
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

/// Walk existing tables from `root_va` (level `top`) down to level `stop`,
/// translating child physical addresses through `to_virt`. Returns `None`
/// when an entry on the path is absent or is a large-page leaf
/// ([`names_table`]): a leaf's frame holds data, not a child table, and must
/// not be descended.
///
/// # Safety
/// `root_va` must be the VA of a valid table frame at level `top` whose
/// reachable child frames are all live; `to_virt` must map their physical
/// addresses to valid VAs, and no other reference to a table on the path may
/// be live while the returned one is.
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
        if !names_table(e, level)
        {
            return None;
        }
        // SAFETY: a present non-leaf entry points at a live child table frame.
        table = unsafe { table_at(to_virt(e.phys_addr())) };
    }
    Some(table)
}

// ── Mapping functions ─────────────────────────────────────────────────────────

/// Map VA `virt` → PA `phys` as a 4 KiB page with `flags`.
///
/// Walks from the root (PML5 or PML4) to the PT, allocating missing
/// intermediate tables from `pool`. `root_va` is the virtual address of the
/// root frame.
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
    // SAFETY: root_va is the VA of the kernel root under construction, a frame
    // `pool` handed out (caller's contract); every child is a table frame
    // `pool` handed out, which PoolState::phys_to_virt resolves (a seed frame
    // through the image, a carve frame through the direct map, which stage 1
    // maps over the carve).
    let pt = unsafe {
        descend_alloc(root_va, virt, root_level(), 0, |e| {
            walk_or_alloc(e, pool).map(|pa| pool.phys_to_virt(pa))
        })?
    };
    *entry_mut(pt, 0, virt).ok_or(PagingError::OutOfFrames)? =
        PageTableEntry::new_page(phys, flags);
    Ok(())
}

/// Map VA `virt` → PA `phys` as a 2 MiB large page with `flags`.
///
/// Walks from the root to the PD, allocating missing tables from `pool`, then
/// installs a large-page leaf at the PD level (no PT allocated).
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
    // SAFETY: as in map_page.
    let pd = unsafe {
        descend_alloc(root_va, virt, root_level(), 1, |e| {
            walk_or_alloc(e, pool).map(|pa| pool.phys_to_virt(pa))
        })?
    };
    *entry_mut(pd, 1, virt).ok_or(PagingError::OutOfFrames)? =
        PageTableEntry::new_large_page(phys, flags);
    Ok(())
}

/// Return the child table physical address from `entry`, allocating a new
/// zeroed pool frame and installing it when `entry` is not present.
fn walk_or_alloc(entry: &mut PageTableEntry, pool: &mut PoolState) -> Result<u64, PagingError>
{
    if entry.is_present()
    {
        Ok(entry.phys_addr())
    }
    else
    {
        let (frame_va, frame_pa) = pool.alloc_frame()?;
        // SAFETY: frame_va is a freshly allocated, exclusively-owned pool frame; write_bytes initializes valid memory.
        unsafe {
            core::ptr::write_bytes(frame_va as *mut u8, 0, 4096);
        }
        *entry = PageTableEntry::new_table(frame_pa);
        Ok(frame_pa)
    }
}

// ── Hardware operations ───────────────────────────────────────────────────────
// Most functions below use privileged instructions and are gated
// `#[cfg(not(test))]` (with `#[cfg(test)]` stubs where host tests need the
// symbol); the direct-map base accessors, `user_va_top`, and
// `read_stack_pointer` also build in test builds and must not be called from
// host tests that would execute their asm.

// ── Boot paging depth ─────────────────────────────────────────────────────────

/// Level count of the paging depth this CPU booted under.
///
/// Written once by [`init_paging_mode`] at kernel entry, before any consumer
/// runs and before APs start (INIT/SIPI provides the happens-before for
/// secondary CPUs, which enter at the BSP's depth); read lock-free everywhere
/// after. The 4-level default keeps host unit tests deterministic without an
/// init call.
static PAGING_LEVELS: AtomicU8 = AtomicU8::new(PagingDepth::Four as u8);

/// Virtual base of the direct physical map, published once by
/// [`init_paging_mode`] from the bootloader's (possibly KASLR-randomized)
/// `BootInfo.direct_map_base`, with the same ordering as [`PAGING_LEVELS`].
/// The default is the 4-level kernel-half floor.
static DIRECT_MAP_BASE_VAL: AtomicU64 = AtomicU64::new(PagingDepth::Four.kernel_va_base());

/// The active depth's exclusive user-mappable top ([`user_va_top`]), resolved
/// at [`init_paging_mode`].
static USER_VA_TOP_VAL: AtomicU64 = AtomicU64::new(PagingDepth::Four.user_va_top());

/// The active depth's exclusive top of the lower canonical half
/// (`1 << 47` or `1 << 56`), resolved at [`init_paging_mode`]. A user RIP at
/// or above it is non-canonical; `syscall_entry` reads it to divert such a
/// return RIP away from `sysretq`.
pub(super) static USER_CANONICAL_LIMIT: AtomicU64 =
    AtomicU64::new(PagingDepth::Four.canonical_user_limit());

/// Publish the paging depth and the direct-map base at kernel entry.
///
/// The bootloader hands the kernel a running translation regime, so
/// `CR4.LA57` is the authoritative record of the negotiated depth. The
/// direct-map base comes from `BootInfo`: the depth's kernel-half floor, or
/// a randomized base above it (KASLR). Halts on a base below that floor or
/// not 1 GiB-aligned; this runs pre-console, matching the silent-halt policy
/// of `BootInfo` validation.
#[cfg(not(test))]
pub fn init_paging_mode(info: &boot_protocol::BootInfo)
{
    let depth = PagingDepth::from_cr4(super::cpu::read_cr4());
    let base = info.direct_map_base;
    if base < depth.kernel_va_base() || !base.is_multiple_of(1 << 30)
    {
        super::cpu::halt_loop();
    }
    PAGING_LEVELS.store(depth as u8, Ordering::Relaxed);
    DIRECT_MAP_BASE_VAL.store(base, Ordering::Relaxed);
    USER_VA_TOP_VAL.store(depth.user_va_top(), Ordering::Relaxed);
    USER_CANONICAL_LIMIT.store(depth.canonical_user_limit(), Ordering::Relaxed);
}

/// Test-build stub: host unit tests run with the 4-level defaults.
#[cfg(test)]
pub fn init_paging_mode(_info: &boot_protocol::BootInfo) {}

/// The paging depth published at kernel entry.
#[expect(
    clippy::unreachable,
    reason = "the decode of PAGING_LEVELS cannot fail: its initialiser and its one store, in \
              init_paging_mode, write only PagingDepth discriminants"
)]
pub fn paging_depth() -> PagingDepth
{
    match PagingDepth::from_levels(PAGING_LEVELS.load(Ordering::Relaxed))
    {
        Some(depth) => depth,
        None => unreachable!(),
    }
}

/// Exclusive top of the active depth's lower canonical half: `1 << 47`, or
/// `1 << 56` under `CR4.LA57`. A user RIP or RSP at or above it is
/// non-canonical.
#[inline]
pub fn user_canonical_limit() -> u64
{
    USER_CANONICAL_LIMIT.load(Ordering::Relaxed)
}

/// Level of the root table under the active depth: 4 (PML5) or 3 (PML4).
fn root_level() -> usize
{
    // A depth has four or five levels, so the subtraction never saturates.
    paging_depth().levels().saturating_sub(1)
}

/// Base virtual address of the direct physical map: at or above the active
/// depth's kernel-half floor, as published from `BootInfo` (KASLR).
#[inline]
pub fn direct_map_base() -> u64
{
    DIRECT_MAP_BASE_VAL.load(Ordering::Relaxed)
}

/// Exclusive upper bound of user-accessible virtual addresses: the active
/// depth's lower canonical half (`1 << 47`, or `1 << 56` under `CR4.LA57`)
/// less its top 4 KiB page.
///
/// The top page stays unmappable, as Linux's `TASK_SIZE_MAX` keeps it, so no
/// user instruction can end at the canonical boundary: the hardware-saved
/// return RIP of a ring-3 interrupt, trap, or `syscall` (the address after the
/// last executed instruction) is then always canonical, and every ring-3
/// `iretq` / `sysretq` is to a canonical RIP. A RIP at the boundary would
/// raise `#GP` in ring 0 after the exit's `swapgs` back to the user GS base,
/// where the CS-keyed `#GP` stub would run kernel code on that base.
#[inline]
pub fn user_va_top() -> u64
{
    USER_VA_TOP_VAL.load(Ordering::Relaxed)
}

/// Write CR3 without an explicit TLB flush.
///
/// On x86-64 without PCID, writing CR3 implicitly flushes the TLB, so this
/// is functionally identical to [`activate`]. Provided for cross-arch API
/// compatibility with RISC-V where `satp` can be written without `sfence.vma`.
///
/// # Safety
/// `root_phys` must be a valid root table (PML5 or PML4) with correct kernel mappings.
#[cfg(not(test))]
pub unsafe fn write_satp_no_fence(root_phys: u64)
{
    // With PCID enabled, load the kernel root under PCID 0 without flushing
    // (CR3 bit 63). Kernel translations are identical across roots, so retaining
    // PCID 0's cached entries across this transition is correct and avoids a
    // flush. Without PCID a CR3 write always flushes, so this degrades to the
    // flushing form (functionally equivalent to `activate`).
    if crate::mm::tag_allocator::tagging_enabled()
    {
        // SAFETY: root_phys is a valid kernel root per caller contract; PCID 0
        // is the kernel's.
        unsafe { activate_tagged(root_phys, 0) };
    }
    else
    {
        // SAFETY: root_phys is a valid kernel root per caller contract.
        unsafe { activate(root_phys) };
    }
}

/// Activate the page tables rooted at `root_phys` by writing CR3.
///
/// The CPU immediately begins using the new tables. Any virtual address that
/// is not mapped in the new tables will fault.
///
/// # Safety
/// The tables must map:
/// - The currently executing kernel code at its virtual address.
/// - The active stack at its current virtual address.
/// - All data accessed immediately after this call.
#[cfg(not(test))]
pub unsafe fn activate(root_phys: u64)
{
    // SAFETY: cr3 write changes active page table; root_phys is a valid root frame.
    unsafe {
        core::arch::asm!(
            "mov cr3, {}",
            in(reg) root_phys,
            options(nostack),
        );
    }
}

/// Activate the page tables rooted at `root_phys` under PCID `tag` **without
/// flushing** the TLB.
///
/// Writes CR3 with the PCID in bits \[11:0\] and bit 63 set, which (with
/// `CR4.PCIDE = 1`) requests "do not invalidate" — cached translations for
/// `tag` and every other PCID are retained (Intel SDM Vol. 3A §4.10.4.1). This
/// is the context-switch fast path: the outgoing space's translations survive.
///
/// # Safety
/// Must execute at ring 0 with `CR4.PCIDE` set. `root_phys` must be a valid
/// root frame (4 KiB-aligned, low 12 bits zero). The tables must map the
/// currently executing code, the active stack, and all data accessed
/// immediately after this call. The caller is responsible for any tag
/// invalidation required for correctness (the generation check in
/// `AddressSpace::activate`).
#[cfg(not(test))]
pub unsafe fn activate_tagged(root_phys: u64, tag: u16)
{
    // Bit 63 = no-invalidate request (valid only when CR4.PCIDE = 1); the PCID
    // occupies bits [11:0]; root_phys supplies bits [51:12] with low bits zero.
    let cr3 = root_phys | u64::from(tag) | (1u64 << 63);
    // SAFETY: CR3 write changes the active page table; root_phys is a valid
    // root frame with zero low bits; PCIDE is set so bit 63 is honoured as the
    // no-flush request rather than faulting.
    unsafe {
        core::arch::asm!(
            "mov cr3, {}",
            in(reg) cr3,
            options(nostack),
        );
    }
}

/// Per-CPU enable of PCID-tagged TLBs: set `CR4.PCIDE` and report the number of
/// hardware tags (PCIDs) available, or `0` when PCID/INVPCID are unsupported.
///
/// Called on the BSP and every AP. On the BSP the returned count seeds the tag
/// pool; on every CPU it sets `CR4.PCIDE`, required before any tagged CR3 load.
///
/// # Safety
/// Must execute at ring 0 with the kernel root in CR3 (low 12 bits zero), at
/// most once per CPU, before any tagged CR3 load.
#[cfg(not(test))]
pub unsafe fn enable_tagged_tlb() -> usize
{
    // SAFETY: caller's contract (ring 0, kernel root in CR3).
    if unsafe { super::cpu::enable_pcid() }
    {
        // 12-bit PCID field ⇒ 4096 tags; tag 0 is reserved for kernel/fallback.
        4096
    }
    else
    {
        0
    }
}

/// No-op on x86-64: this arch has no boot-gated paging extensions beyond
/// the baseline already asserted by `cpu::verify_baseline` and
/// [`enable_nx`]. The riscv64 implementation refuses hardware lacking
/// Svpbmt/Svinval/Svnapot here.
#[cfg(not(test))]
pub unsafe fn verify_paging_extensions() {}

/// Enable No-Execute by setting `IA32_EFER.NXE` (bit 11) via RDMSR/WRMSR.
///
/// Must be called before activating page tables that use the NX bit,
/// because bit 63 of a PTE is "reserved" when NXE = 0.
///
/// # Safety
/// Must execute at privilege level 0. Does not check CPUID: NX is a required
/// feature gated by `cpu::verify_baseline` (see
/// [platform-requirements.md](../../../../../docs/platform-requirements.md)
/// § x86-64 Classification).
#[cfg(not(test))]
pub unsafe fn enable_nx()
{
    /// `IA32_EFER` MSR address.
    const IA32_EFER: u32 = 0xC000_0080;
    /// No-Execute Enable bit.
    const NXE: u64 = 1 << 11;

    let lo: u32;
    let hi: u32;
    // SAFETY: rdmsr executes at ring 0; reading IA32_EFER is an architecture-defined MSR operation.
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") IA32_EFER,
            out("eax") lo,
            out("edx") hi,
            options(nostack, nomem),
        );
    }
    let efer = (u64::from(hi) << 32) | u64::from(lo) | NXE;
    // SAFETY: wrmsr executes at ring 0; setting NXE in IA32_EFER, read above, is an
    // architecture-defined MSR operation.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") IA32_EFER,
            in("eax") (efer & 0xFFFF_FFFF) as u32,
            in("edx") (efer >> 32) as u32,
            options(nostack, nomem),
        );
    }
}

/// Read the current stack pointer (RSP).
///
/// Used before activating new page tables to determine which region to
/// identity-map for the boot stack.
pub fn read_stack_pointer() -> u64
{
    let sp: u64;
    // SAFETY: reading RSP is architecture primitive; safe at ring 0.
    unsafe {
        core::arch::asm!("mov {}, rsp", out(reg) sp, options(nostack, nomem));
    }
    sp
}

/// Rebase the boot stack from identity-mapped to the direct physical map.
///
/// Adds `direct_map_base` to RSP, switching from VA == PA to
/// VA == `direct_map_base` + PA. Both mappings cover the same physical
/// frames; this eliminates the 64 KiB identity-map limit.
///
/// # Safety
/// Must be called exactly once, immediately after `activate`, while the
/// boot stack identity mapping is still valid. `direct_map_base` must be
/// the base of a direct physical map that covers all of physical RAM.
///
/// # Codegen invariant — `#[inline(never)]` plus no `options(nostack)`
/// Rust inline asm cannot list RSP as an output (it's a reserved
/// register), so LLVM has no formal channel to learn that the
/// `add rsp, {base}` body modifies RSP. If LLVM inlines this function
/// into the caller (`kernel_entry`), it freely hoists any RSP-relative
/// local-address materialisation (`lea reg, [rsp + imm]`) to *before*
/// the rebase, producing a stale low-VA pointer the kernel page tables
/// do not cover. The next dereference page-faults. riscv64's
/// `rebase_boot_stack` has the same hazard and the same fix.
///
/// `#[inline(never)]` is the fix: an opaque function call is an
/// optimisation barrier the scheduler cannot move ops across, so every
/// RSP-derived expression in the caller materialises on the correct
/// side of the rebase. Dropping `options(nostack)` is belt-and-braces.
#[cfg(not(test))]
#[inline(never)]
pub unsafe fn rebase_boot_stack(direct_map_base: u64)
{
    // SAFETY: adding the direct-map offset to RSP switches to the same
    // physical memory through the direct map virtual range. Both the
    // identity mapping (old) and direct map (new) are valid at this point.
    unsafe {
        core::arch::asm!(
            "add rsp, {base}",
            base = in(reg) direct_map_base,
        );
    }
}

/// No-op test stub.
#[cfg(test)]
pub unsafe fn rebase_boot_stack(_direct_map_base: u64) {}

/// Read the current page table root physical address from CR3.
///
/// Returns the physical address of the active root table. Strips the low
/// 12 bits (PCID and flags) per the CR3 layout specification.
///
/// # Safety
/// Must be called at ring 0.
#[cfg(not(test))]
pub unsafe fn read_root_phys() -> u64
{
    let cr3: u64;
    // SAFETY: reading cr3 is architecture primitive; safe at ring 0.
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nostack, nomem));
    }
    // Strip low 12 bits (PCID field / flags in no-PCID mode).
    cr3 & !0xFFF
}

/// Map a single 4 KiB user page `virt` → `phys` in the page table rooted at
/// `root_virt`, drawing missing intermediate frames from
/// `crate::mm::kernel_pt_pool`. The leaf records `grant` in its software bits.
///
/// Returns the [`MapOutcome`](crate::mm::paging::MapOutcome) classifying the
/// rewrite so the caller can decide whether a remote shootdown is required.
///
/// # Errors
/// Returns `Err(())` if the kernel PT pool is exhausted.
///
/// # Safety
/// `root_virt` must be the direct-map virtual address of a valid 4 KiB root
/// frame (PML5 or PML4). `virt` must be in the lower (user) half. `phys` must be 4 KiB-aligned.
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

    // SAFETY: root_virt is the direct-map VA of a valid user root (caller
    // contract); every child user_walk_or_alloc yields is a kernel PT-pool
    // frame, reachable through the direct map.
    let pt = unsafe {
        descend_alloc(root_virt, virt, root_level(), 0, |e| {
            user_walk_or_alloc(e).map(phys_to_virt)
        })
    }
    .map_err(drop)?;

    let pte = new_user_leaf(phys, flags, grant);
    let slot = entry_mut(pt, 0, virt).ok_or(())?;
    let prior = slot.0;
    *slot = pte;

    Ok(classify_user_map(prior, pte.0))
}

/// Walk an existing page table entry or allocate a new child frame from the
/// kernel PT pool (`crate::mm::kernel_pt_pool`). A large leaf is refused with
/// [`PagingError::OutOfFrames`]: only a window whose leaf table came from the
/// space's own pool is promoted, and this path has no pool to demote from.
#[cfg(not(test))]
fn user_walk_or_alloc(entry: &mut PageTableEntry) -> Result<u64, PagingError>
{
    if entry.is_present()
    {
        if entry.0 & LARGE_PAGE != 0
        {
            return Err(PagingError::OutOfFrames);
        }
        return Ok(entry.phys_addr());
    }

    // Pool returns zero-filled pages; no further write_bytes needed.
    let frame_pa = crate::mm::kernel_pt_pool::alloc_pt_page().ok_or(PagingError::OutOfFrames)?;

    let mut table_pte = PageTableEntry::new_table(frame_pa);
    table_pte.0 |= USER;
    *entry = table_pte;

    Ok(frame_pa)
}

/// Map a single 4 KiB user page, drawing intermediate page-table frames from
/// an `AddressSpaceObject`'s growth pool instead of the kernel page-table
/// pool.
///
/// Each new PT page is charged to the AS's growth budget; exhaustion returns
/// `Err(())` (see [capability-model.md](../../../../../docs/capability-model.md)
/// § Address-space and `CSpace` growth budgets). The leaf records `grant` in
/// its software bits. A 2 MiB leaf that maps `virt` is demoted first
/// ([`demote_large_leaf`]), so the rewrite and its classification see the
/// 4 KiB leaf the page has.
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

    // SAFETY: root_virt is the direct-map VA of a valid user root (caller
    // contract); every child user_walk_or_alloc_pooled yields is a frame of
    // aso's pool, reachable through the direct map.
    let pt = unsafe {
        descend_alloc(root_virt, virt, root_level(), 0, |e| {
            user_walk_or_alloc_pooled(e, aso).map(phys_to_virt)
        })
    }
    .map_err(drop)?;

    let pte = new_user_leaf(phys, flags, grant);
    let slot = entry_mut(pt, 0, virt).ok_or(())?;
    let prior = slot.0;
    *slot = pte;

    Ok(classify_user_map(prior, pte.0))
}

/// Pages one [`map_user_group_pooled`] call maps: one, since x86-64 has no
/// contiguity hint for 4 KiB leaves, so every page is mapped on its own.
pub const USER_MAP_GROUP_PAGES: usize = 1;

/// The x86-64 side of the RISC-V group map: no group exists, so it maps
/// nothing and returns `false`; `syscall::mem` never calls it, since
/// [`USER_MAP_GROUP_PAGES`] is one.
///
/// # Safety
/// None needed: it touches no state.
#[cfg(not(test))]
pub unsafe fn map_user_group_pooled(
    _root_virt: u64,
    _virt: u64,
    _phys: u64,
    _flags: crate::mm::paging::PageFlags,
    _grant: LeafGrant,
    _aso: &crate::cap::object::AddressSpaceObject,
) -> bool
{
    false
}

/// A user 4 KiB leaf for `phys` with the rights of `flags` and the software
/// bits of `grant`.
fn new_user_leaf(phys: u64, flags: PageFlags, grant: LeafGrant) -> PageTableEntry
{
    let mut pte = PageTableEntry::new_page(phys, flags);
    pte.0 |= USER;
    if grant.writable
    {
        pte.0 |= GRANT_WRITE;
    }
    if grant.executable
    {
        pte.0 |= GRANT_EXECUTE;
    }
    pte
}

/// The [`LeafGrant`] a user leaf PTE records.
pub fn user_leaf_grant(pte: u64) -> LeafGrant
{
    LeafGrant {
        writable: pte & GRANT_WRITE != 0,
        executable: pte & GRANT_EXECUTE != 0,
    }
}

/// Pooled equivalent of [`user_walk_or_alloc`]: pulls a freshly-zeroed PT
/// frame from the AS's growth pool when an entry is absent, and demotes a
/// 2 MiB user leaf to the table of its 4 KiB leaves ([`demote_large_leaf`]),
/// the only leaf above a PT the user path makes. Runs under `pt_lock`
/// ([`map_user_page_pooled`]'s contract).
#[cfg(not(test))]
fn user_walk_or_alloc_pooled(
    entry: &mut PageTableEntry,
    aso: &crate::cap::object::AddressSpaceObject,
) -> Result<u64, PagingError>
{
    if entry.is_present()
    {
        if entry.0 & LARGE_PAGE == 0
        {
            return Ok(entry.phys_addr());
        }
        // SAFETY: pt_lock is held (map_user_page_pooled's contract); the entry
        // is a PD entry of aso's table holding a user large leaf.
        return unsafe { demote_large_leaf(entry, aso) }.ok_or(PagingError::OutOfFrames);
    }

    let frame_pa = aso.alloc_pt_page().ok_or(PagingError::OutOfFrames)?;

    let mut table_pte = PageTableEntry::new_table(frame_pa);
    table_pte.0 |= USER | POOLED_TABLE;
    *entry = table_pte;

    Ok(frame_pa)
}

/// Replace the 2 MiB user leaf in the PD entry `slot` with a table of the 512
/// 4 KiB leaves it stands for ([`large_leaf_member`]) and return that table's
/// physical address; `None`, changing nothing, when no frame is to be had.
///
/// The table is built in a frame of `aso`'s demotion stack, which holds one
/// for each large leaf, so a demotion does not allocate; an empty stack, which
/// that invariant excludes, falls back to the growth pool. The entries are
/// written before the one swap that links them, so every page of the window
/// stays mapped throughout. The swap returns the leaf with the A and D the
/// processor set since it was read, and those are added to every entry. No
/// flush: a CPU may still hold the 2 MiB translation, which maps each page as
/// its entry now does, and the processor may use either size for an address
/// until the page is invalidated (Intel SDM Vol. 3A § 4.10.2.3); the change
/// that follows the demotion invalidates its own page.
///
/// # Safety
/// The caller holds the address space's `pt_lock`; `slot` is a PD entry of
/// the page table `aso` wraps and holds a user large leaf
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
    debug_assert!(popped.is_some(), "a large leaf without its demotion frame");
    let table_pa = popped.or_else(|| aso.alloc_pt_page())?;
    // SAFETY: the frame is this space's, off every list, and no entry names
    // it, so this is its only reference; the direct map reaches it.
    let table = unsafe { table_at(phys_to_virt(table_pa)) };
    let word = leaf_word(slot);
    let leaf = word.load(Ordering::Relaxed);
    for (offset, e) in (0u64..).step_by(4096).zip(table.iter_mut())
    {
        *e = PageTableEntry(large_leaf_member(leaf, offset));
    }
    // The entries are written before the directory names the table, so a
    // walk through the new entry finds them.
    core::sync::atomic::fence(Ordering::Release);
    let mut link = PageTableEntry::new_table(table_pa);
    link.0 |= USER | POOLED_TABLE;
    let last = word.swap(link.0, Ordering::Relaxed);
    let late = leaf_own_bits(leaf, last & !leaf);
    if late != 0
    {
        for e in table.iter_mut()
        {
            leaf_word(e).fetch_or(late, Ordering::Relaxed);
        }
    }
    Some(table_pa)
}

/// The PT that holds `virt`'s 4 KiB leaf in the user page table at
/// `root_virt`, demoting the 2 MiB leaf that maps `virt` first
/// ([`demote_large_leaf`]); `None` when no table or large leaf covers
/// `virt`, or the demotion finds no frame.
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
    let pd = unsafe { descend_existing(root_virt, virt, root_level(), 1, phys_to_virt) }?;
    let slot = entry_mut(pd, 1, virt)?;
    let table_pa = if is_user_large_leaf(*slot)
    {
        // SAFETY: pt_lock is held and aso wraps this table (caller's
        // contract); the slot holds a user large leaf.
        unsafe { demote_large_leaf(slot, aso) }?
    }
    else if names_table(*slot, 1)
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
/// one large leaf when its 512 leaves are one translation ([`large_leaf_of`])
/// and its leaf table came from the space's own pool ([`POOLED_TABLE`]),
/// returning the replaced table's physical address; `None`, changing
/// nothing, otherwise. A window filled in VA order, or in reverse, completes at
/// its last or first slot, so those two are read before the rest.
///
/// One store replaces the table pointer with a leaf that maps every page as
/// the table's entry does, so the window stays mapped throughout. The caller
/// then invalidates the space's translations on every CPU that runs it,
/// paging-structure caches included, and only then calls
/// [`finish_user_promotion`], all under the same `pt_lock` hold.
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
    let pd = unsafe { descend_existing(root_virt, window, root_level(), 1, phys_to_virt) }?;
    let slot = entry_mut(pd, 1, window)?;
    let pointer = *slot;
    if !names_table(pointer, 1) || pointer.0 & POOLED_TABLE == 0
    {
        return None;
    }
    // SAFETY: a present table entry names a live leaf table.
    let table = unsafe { table_at(phys_to_virt(pointer.phys_addr())) };
    let ends_present = [0, LARGE_LEAF_PAGES - 1]
        .iter()
        .all(|&i| table.get(i).is_some_and(|e| e.is_present()));
    if !ends_present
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
/// [`promote_user_window`] began, once every CPU that runs the space has
/// invalidated its translations: add to the large leaf the A and D the
/// processor set in the replaced table `old_table` before that
/// invalidation, then push `old_table` onto `aso`'s demotion stack. No CPU
/// walks the table after the invalidation, so its bits are final and its
/// first word may take the stack's link.
///
/// # Safety
/// As [`promote_user_window`], under the same `pt_lock` hold, after the
/// invalidation; `old_table` is what it returned for `window`, and `aso`
/// wraps the page table.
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
    let pd = unsafe { descend_existing(root_virt, window, root_level(), 1, phys_to_virt) };
    if let Some(slot) = pd.and_then(|pd| entry_mut(pd, 1, window))
        && is_user_large_leaf(*slot)
    {
        let own = leaf_own_bits(slot.0, bits);
        leaf_word(slot).fetch_or(own, Ordering::Relaxed);
    }
    // SAFETY: pt_lock is held; the frame came from aso's pool and no CPU
    // walks it any more (caller's contract).
    unsafe { aso.push_demotion_table(old_table) };
}

/// Whether a per-VA invalidation ([`flush_page`], [`inval_page`]) also drops the
/// paging-structure-cache entries that name a freed intermediate table. True on
/// x86-64: `invlpg` invalidates every paging-structure-cache entry of the current
/// PCID.
pub const VA_INVAL_DROPS_TABLE_CACHES: bool = true;

/// Flush the TLB entry for a single page at `virt` using `invlpg`.
///
/// Must be called after modifying or clearing a leaf PTE so the CPU stops
/// using the cached translation.
///
/// # Safety
/// Must execute at ring 0. `virt` need not be mapped; `invlpg` on an
/// unmapped address is safe (architecturally a no-op with respect to faults).
#[cfg(not(test))]
pub unsafe fn flush_page(virt: u64)
{
    // SAFETY: invlpg flushes TLB entry for specified VA; architecture primitive.
    unsafe {
        core::arch::asm!(
            "invlpg [{}]",
            in(reg) virt,
            options(nostack),
        );
    }
}

// ── Tagged (PCID) invalidation ────────────────────────────────────────────────
// INVPCID lets a CPU invalidate translations tagged with an arbitrary PCID,
// independent of the PCID currently loaded in CR3. Used by the tagged-TLB path
// for per-VA remote shootdown (type 0) and whole-tag flush (type 1).

/// INVPCID type 0: invalidate one linear address within one PCID.
const INVPCID_TYPE_ADDR: u64 = 0;
/// INVPCID type 1: invalidate all non-global entries of one PCID.
const INVPCID_TYPE_SINGLE: u64 = 1;

/// 128-bit INVPCID descriptor (Intel SDM Vol. 2A, "INVPCID").
///
/// First qword: PCID in bits \[11:0\], bits \[63:12\] reserved (must be zero).
/// Second qword: the linear address (ignored for type 1).
#[repr(C, align(16))]
struct InvpcidDescriptor
{
    pcid: u64,
    linear_addr: u64,
}

/// Execute `invpcid` with the given invalidation `kind` and descriptor.
///
/// # Safety
/// Must execute at ring 0 with `CR4.PCIDE` set; the descriptor's reserved bits
/// must be zero.
#[cfg(not(test))]
unsafe fn invpcid(kind: u64, desc: &InvpcidDescriptor)
{
    // SAFETY: invpcid is a ring-0 TLB primitive; desc is a valid 16-byte
    // descriptor with reserved bits zero (constructed by the callers below).
    // The asm reads the descriptor memory, so no nomem/readonly is asserted.
    unsafe {
        core::arch::asm!(
            "invpcid {kind}, [{desc}]",
            kind = in(reg) kind,
            desc = in(reg) desc,
            options(nostack),
        );
    }
}

/// Invalidate the TLB entry for `virt` tagged with PCID `tag` on the current
/// CPU (INVPCID type 0), regardless of the PCID currently loaded in CR3.
///
/// # Safety
/// Must execute at ring 0 with `CR4.PCIDE` set.
#[cfg(not(test))]
pub unsafe fn flush_page_tagged(virt: u64, tag: u16)
{
    let desc = InvpcidDescriptor {
        pcid: u64::from(tag),
        linear_addr: virt,
    };
    // SAFETY: ring 0 with PCIDE set (caller contract); well-formed type-0 descriptor.
    unsafe {
        invpcid(INVPCID_TYPE_ADDR, &desc);
    }
}

/// Invalidate all non-global TLB entries tagged with PCID `tag` on the current
/// CPU (INVPCID type 1). Used when a tag is (re)assigned to a new address space
/// or when a switched-away space accrued unmaps while this CPU was elsewhere.
///
/// # Safety
/// Must execute at ring 0 with `CR4.PCIDE` set.
#[cfg(not(test))]
pub unsafe fn flush_tag(tag: u16)
{
    let desc = InvpcidDescriptor {
        pcid: u64::from(tag),
        linear_addr: 0,
    };
    // SAFETY: ring 0 with PCIDE set (caller contract); well-formed type-1 descriptor.
    unsafe {
        invpcid(INVPCID_TYPE_SINGLE, &desc);
    }
}

// ── Batched invalidation ──────────────────────────────────────────────────────
// x86-64 has no deferred-invalidation instructions: `invlpg` and INVPCID are
// individually complete, so the batch brackets are no-ops and the per-VA
// calls delegate to the single-VA primitives. The surface exists for the
// riscv64 Svinval sequence (`sfence.w.inval; sinval.vma …; sfence.inval.ir`).

/// Open a batched-invalidation window. No-op on x86-64.
///
/// # Safety
/// Must execute at ring 0 (for symmetry with the riscv64 contract).
#[cfg(not(test))]
pub unsafe fn inval_batch_begin() {}

/// Invalidate `virt` inside an open batch window — `invlpg`, identical to
/// [`flush_page`].
///
/// # Safety
/// As [`flush_page`].
#[cfg(not(test))]
pub unsafe fn inval_page(virt: u64)
{
    // SAFETY: caller contract matches flush_page.
    unsafe { flush_page(virt) }
}

/// Invalidate `virt` within PCID `tag` inside an open batch window —
/// INVPCID type 0, identical to [`flush_page_tagged`].
///
/// # Safety
/// As [`flush_page_tagged`].
#[cfg(not(test))]
pub unsafe fn inval_page_tagged(virt: u64, tag: u16)
{
    // SAFETY: caller contract matches flush_page_tagged.
    unsafe { flush_page_tagged(virt, tag) }
}

/// Close a batched-invalidation window. No-op on x86-64.
///
/// # Safety
/// Must execute at ring 0, paired with a preceding [`inval_batch_begin`].
#[cfg(not(test))]
pub unsafe fn inval_batch_end() {}

/// Remove a single user-space mapping at `virt` from the page table rooted at
/// `root_virt`.
///
/// Walks from the root to the PT, demoting a 2 MiB leaf that maps `virt`
/// first ([`demote_large_leaf`]). If any intermediate level is not present,
/// returns immediately (nothing to unmap). On reaching the leaf, zeros the
/// PTE and calls `flush_page`.
///
/// Intermediate page table frames are left in place even if they become
/// empty; the reclaiming span path is [`unmap_user_region_pooled`] (see
/// [memory-internals.md](../../../docs/memory-internals.md) § Page Table Node
/// Ownership).
///
/// # Safety
/// `root_virt` must be the direct-map virtual address of a valid 4 KiB root
/// frame, `aso` must wrap that page table, and the caller must hold its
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
    let Some(leaf) =
        (unsafe { user_leaf_table(root_virt, virt, aso) }).and_then(|pt| entry_mut(pt, 0, virt))
    else
    {
        return;
    };
    *leaf = PageTableEntry(0);

    // SAFETY: invlpg flushes TLB entry for specified VA; architecture primitive.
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
/// non-root table frames freed. Passes the frame of each present leaf it clears to `on_leaf`, in VA
/// order, after the clear.
///
/// Walks from the root (PML5 or PML4) to the PT over the span, clearing
/// in-range leaf PTEs and passing over an absent table at any level whole, so
/// an unmapped stretch costs one entry read per table it would have held.
/// With [`EmptyTables::Keep`] (`SYS_MEM_UNMAP` with flags 0) every table stays.
/// With `Reclaim`, a table is freed only when it is fully empty afterwards
/// **and** its parent entry carries [`POOLED_TABLE`] (the frame came from
/// `aso`'s pool) — emptiness, not span-containment, is the gate, so a boundary
/// table shared with a live neighbour (or the guard-page table whose first
/// slot sits just outside the span) is reclaimed exactly when its last live
/// entry clears. With `Reclaim`, a 2 MiB user leaf whose window lies wholly
/// in the span is cleared whole: its 512 frames go to `on_leaf`, and the
/// demotion-stack frame it holds is freed to the pool, as the emptied leaf
/// table of the 4 KiB path would be. One the span cuts, and every one under
/// `Keep`, is demoted first ([`demote_large_leaf`]), so its leaf table stays
/// linked under `Keep` ([`EmptyTables::clears_large_leaf_whole`]). The root
/// frame is never freed.
///
/// Issues no TLB flush: the caller (`AddressSpace::unmap_piece`, for one
/// 2 MiB piece of a `SYS_MEM_UNMAP` span) invalidates the span's TLB and
/// paging-structure-cache entries on every CPU
/// running the space while holding `pt_lock`, so a freed frame cannot be popped
/// and reused before every CPU is coherent (see
/// [memory-internals.md](../../../docs/memory-internals.md) § TLB Management).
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

    // The caller's span lies in the user half, so neither operation saturates.
    let virt_end = virt_base.saturating_add((page_count as u64).saturating_mul(PAGE_SIZE as u64));
    let mut freed = 0usize;

    // SAFETY: root_virt is the direct-map VA of a valid user root (caller's
    // contract).
    let root = unsafe { table_at(root_virt) };
    // SAFETY: root is a live table at the root level; aso wraps this page
    // table and the caller holds its pt_lock (caller's contract).
    unsafe {
        unmap_span(
            root,
            root_level(),
            virt_base..virt_end,
            aso,
            tables,
            &mut freed,
            on_leaf,
        );
    }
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
            let Some(slot) = entry_mut(table, 0, va)
            else
            {
                continue;
            };
            let leaf = *slot;
            *slot = PageTableEntry(0);
            if leaf.is_present()
            {
                on_leaf(leaf.phys_addr());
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
            // contract); the slot holds a user large leaf. A failure, which
            // the demotion stack excludes, leaves the window mapped and is
            // passed over below as a leaf.
            let _ = unsafe { demote_large_leaf(slot, aso) };
        }
        if let Some(slot) = entry_mut(table, level, va)
            && names_table(*slot, level)
        {
            let e = *slot;
            let child_pa = e.phys_addr();
            // SAFETY: a present non-leaf entry points at a live child table.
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

/// Clear the 2 MiB user leaf in the PD entry `slot`, the leaf of the window at
/// `window`, pass its 512 frames to `on_leaf` in VA order, and free the frame
/// the demotion stack holds for it to the pool, counting it in `freed`: the
/// leaf table a 4 KiB unmap of the whole window would have emptied and freed.
///
/// # Safety
/// The caller holds the address space's `pt_lock`; `slot` is a PD entry of
/// the page table `aso` wraps and holds a user large leaf.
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
    debug_assert!(held.is_some(), "a large leaf without its demotion frame");
    if let Some(frame) = held
    {
        // SAFETY: the frame came from aso's pool and is on no list and in no
        // table; pt_lock is held, so it is reused only after the caller's
        // closing invalidation.
        unsafe { aso.free_pt_page(frame) };
        // Bounded by the table frames of the address space.
        *freed = freed.saturating_add(1);
    }
}

/// Pass the frame of every present 4 KiB leaf in the user half (root slots
/// 0..256, below the active depth's canonical split) of the page table rooted
/// at `root_virt` to `on_leaf`, changing nothing. A 2 MiB user leaf passes
/// its 512 frames, after an `on_table` call of its own, as the leaf table it
/// stands for would.
///
/// Drives the frame-map release of an address space's teardown
/// (`AddressSpace::release_mapped_frames`). `on_table` runs before each
/// table's entries are read, the root's included, so the caller counts the
/// walk's work in tables and may open an interrupt window there.
///
/// # Safety
/// `root_virt` must be the direct-map VA of a valid 4 KiB root frame whose
/// tables no other CPU modifies during the walk.
#[cfg(not(test))]
pub unsafe fn for_each_user_leaf(
    root_virt: u64,
    on_table: &mut impl FnMut(),
    on_leaf: &mut impl FnMut(u64),
)
{
    let limit = USER_CANONICAL_LIMIT.load(Ordering::Relaxed);
    // SAFETY: root_virt is the direct-map VA of a valid root (caller's contract).
    let root = unsafe { table_at(root_virt) };
    // SAFETY: root is a live table at the root level, unmodified meanwhile.
    unsafe { walk_leaves(root, root_level(), 0, limit, on_table, on_leaf) };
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
                on_leaf(e.phys_addr());
            }
        }
        return;
    };

    let mut va = lo;
    while va < hi
    {
        let entry_end = hi.min(next_level_boundary(level, va));
        if let Some(e) = entry(table, level, va)
        {
            if level == 1 && is_user_large_leaf(e)
            {
                on_table();
                for page in (va..entry_end).step_by(PAGE_SIZE)
                {
                    on_leaf(large_leaf_frame(e.0, page));
                }
            }
            else if names_table(e, level)
            {
                // SAFETY: a present non-leaf entry points at a live child table.
                let child = unsafe { table_at(phys_to_virt(e.phys_addr())) };
                // SAFETY: child is a live table at child_level (this call's contract).
                unsafe { walk_leaves(child, child_level, va, entry_end, on_table, on_leaf) };
            }
        }
        va = entry_end;
    }
}

// ── Accessed-bit harvest ──────────────────────────────────────────────────────

/// The leaf `slot` as an atomic word. The processor sets a leaf's A and D bits
/// with locked updates whatever lock the kernel holds, so a harvest updates the
/// word atomically and loses none of them.
#[cfg(not(test))]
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
/// A page of a 2 MiB leaf reads the leaf's A: the processor sets A in the
/// leaf whichever page of the window it accessed. Changes no leaf.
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
                |on_accessed: &mut _, slot, va| {
                    if slot.is_present() && leaf_word(slot).load(Ordering::Relaxed) & ACCESSED != 0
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
/// is skipped. Returns whether a large leaf was split.
///
/// A 2 MiB leaf keeps its A unless the span covers its whole window and
/// `reported` names every page of it: the leaf's A records an access to any
/// page of the window, so clearing it for part of the window could hide an
/// access to a page the call did not report, and the window keeps reading
/// accessed instead (an over-report). With `split`, the address space's
/// object, a 2 MiB leaf with A set and a reported page in the span is demoted
/// instead ([`demote_large_leaf`]), each of its 4 KiB leaves holding the
/// leaf's A, and the reported pages are cleared as 4 KiB leaves are; the
/// caller then invalidates the space's translations on every CPU that runs it,
/// so that no CPU completes an access through the 2 MiB translation without
/// setting A in the leaf of the page it accessed.
///
/// Flushes no TLB otherwise: a CPU that still caches a leaf completes accesses
/// without setting A again, so the next harvest under-reports that page
/// ([memory-internals.md](../../../docs/memory-internals.md) § Accessed Bits).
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

    let mut demoted = false;
    let mut visit = (
        |(): &mut (), slot: &mut PageTableEntry, va: u64| {
            if slot.is_present() && reported(va)
            {
                leaf_word(slot).fetch_and(!ACCESSED, Ordering::Relaxed);
            }
        },
        |(): &mut (), slot: &mut PageTableEntry, lo: u64, hi: u64| {
            let warm = leaf_word(slot).load(Ordering::Relaxed) & ACCESSED != 0;
            if let Some(aso) = split
                && warm
                && (lo..hi).step_by(PAGE_SIZE).any(reported)
            {
                // SAFETY: pt_lock is held and aso wraps this table (caller's
                // contract); the slot holds a user large leaf.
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

/// Pass the slot of each leaf of `[virt_base, virt_base + page_count * 4 KiB)`
/// that a present table holds to `visit`, with `state`, in VA order, as
/// [`walk_leaf_slots`] does.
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
        impl FnMut(&mut S, &mut PageTableEntry, u64),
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
        walk_leaf_slots(root, root_level(), virt_base, virt_end, state, visit);
    }
}

/// Pass the slot of each leaf of `[lo, hi)` under `table` (a table at
/// `level`) that a present table holds to `visit`, with `state`, the value its
/// two visitors share: each page slot of a leaf table, present or not, with its
/// VA, to `visit.0`, and each 2 MiB user leaf, with the part `[lo, hi)` of the
/// span it maps, to `visit.1`. When `visit.1` returns `true`, it has demoted
/// the large leaf, and the walk goes on through the new leaf table. The page
/// visitor is a closure of its own, as on a walk with no large leaves, so that
/// the per-page step, the one a harvest repeats, carries no large-leaf case.
/// Bounded recursion: `level <= 4`.
///
/// # Safety
/// `table` must be a live table at `level` whose reachable child frames are
/// live; the caller must hold the address space's `pt_lock`.
#[cfg(not(test))]
unsafe fn walk_leaf_slots<S>(
    table: &mut [PageTableEntry; 512],
    level: usize,
    lo: u64,
    hi: u64,
    state: &mut S,
    visit: &mut (
        impl FnMut(&mut S, &mut PageTableEntry, u64),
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
            if let Some(slot) = entry_mut(table, 0, va)
            {
                (visit.0)(state, slot, va);
            }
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
                // Demoted: the entry now names the large leaf's new leaf table.
                e = *slot;
            }
            if names_table(e, level)
            {
                // SAFETY: a present non-leaf entry points at a live child table.
                let child = unsafe { table_at(phys_to_virt(e.phys_addr())) };
                // SAFETY: child is a live table at child_level (this call's
                // contract).
                unsafe {
                    walk_leaf_slots(child, child_level, va, entry_end, state, visit);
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
/// it does not take. A page of a 2 MiB user leaf is passed as the 4 KiB leaf it
/// stands for ([`large_leaf_member`]) and counts as one entry, as that leaf
/// would.
///
/// Returns the first VA the scan did not finish: the VA of the leaf `on_leaf`
/// did not take, the start of the span of the entry the budget stopped
/// before (the page, for a page of a large leaf), or `hi` once the whole span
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
            let e = unsafe { read_entry(table_va, table_index(level, va)) };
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
                    if !(self.on_leaf)(page, member & PHYS_MASK, member)
                    {
                        return Some(page);
                    }
                }
            }
            else if let Some(child_level) = level.checked_sub(1)
            {
                if names_table(e, level)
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
            else if e.is_present() && !(self.on_leaf)(va, e.phys_addr(), e.0)
            {
                return Some(va);
            }
            va = end;
        }
        None
    }
}

/// x86-64 implementation of [`crate::mm::paging::unmap_identity_page`].
///
/// Walks the kernel root from `phys_to_virt(kernel_root_table_pa())` down to
/// the leaf PT covering `pa` and clears the leaf entry. Bails silently if any
/// intermediate level is absent (the mapping was already torn down or
/// never installed) or is a large-page leaf (clearing a 4 KiB region inside
/// one would corrupt the leaf's physical range). Issues a local `invlpg`, then broadcasts a TLB
/// shootdown to every other online CPU.
///
/// Intermediate tables are NOT freed — they may host other low-VA mappings
/// (additional trampoline pages, future low-PA identity entries).
#[cfg(not(test))]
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
    // Phase 3; the walk is read-only until the leaf clear below.
    let Some(leaf) = (unsafe { descend_existing(root_va, virt, root_level(), 0, phys_to_virt) })
        .and_then(|pt| entry_mut(pt, 0, virt))
    else
    {
        return;
    };
    *leaf = PageTableEntry(0);

    // Local invalidate, then broadcast to every other online CPU. The
    // shootdown routine requires preemption disabled and handles the
    // interrupt window for mutual shootdown itself.
    // SAFETY: invlpg is a per-CPU architectural primitive; shootdown
    // contract met by acquiring preemption around the broadcast.
    unsafe { flush_page(virt) };

    let cpu_count = crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed) as usize;
    let remote = crate::cpu_mask::MaskSource::Below(cpu_count);
    crate::percpu::preempt_disable();
    // SAFETY: root_pa is the active kernel root; remote names only online CPUs
    // (the shootdown leaves this one out, and returns at once when it is the
    // only one); preemption disabled around the shootdown. Tag 0: this is a
    // kernel identity mapping torn down at boot, not a tagged user space.
    unsafe { crate::mm::tlb_shootdown::shootdown(root_pa, &remote, virt, 0) };
    crate::percpu::preempt_enable();
}

// ── Direct-map holes ──────────────────────────────────────────────────────────
// A guard page below a kernel stack (`crate::mm::stack_guard`) is a hole in
// the direct map: one 4 KiB entry left not present. The 2 MiB leaf that maps
// a guard's chunk is first split into a leaf table of the same translation.
// `stack_guard` serialises every edit; a hole's stale translations are
// dropped by a local flush at boot or the guard epoch at a later switch-in
// (core/kernel/docs/memory-internals.md § Kernel Stack Guards).

/// Direct-map flags of a RAM page: read-write, never executable, write-back
/// (`mm::paging::init_kernel_page_tables` maps RAM so).
const DIRECT_RAM: PageFlags = PageFlags {
    readable: true,
    writable: true,
    executable: false,
    cache: CacheMode::WriteBack,
};

/// Fill `table` with the 512 4 KiB direct-map entries of the 2 MiB chunk at
/// `chunk`: the translation of the large leaf it replaces.
fn split_chunk_entries(table: &mut [PageTableEntry; 512], chunk: u64)
{
    crate::mm::paging::fill_split_table(table, chunk, |phys| {
        PageTableEntry::new_page(phys, DIRECT_RAM)
    });
}

/// Leave the direct-map page at `virt` not present. When a 2 MiB leaf maps
/// it, the leaf is first replaced by a leaf table with the same translation,
/// built in the frame `take_table` returns.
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
/// a 2 MiB leaf as [`hole_direct_map_page`] does. From then on only
/// shadow-stack accesses write it; ordinary loads still read it.
///
/// # Errors
/// As [`hole_direct_map_page`].
///
/// # Safety
/// As [`hole_direct_map_page`], with "nothing reaches it" read as "nothing
/// writes it but its shadow stack" until [`fill_direct_map_page`] restores it.
/// A CPU holding a stale writable translation of the page must flush it
/// before it runs on the page as a shadow stack: a shadow-stack access through
/// that translation faults.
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
/// leaf that maps it first.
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
    let pd = unsafe { descend_existing(root_va, virt, root_level(), 1, phys_to_virt) }
        .ok_or(PagingError::NotMapped)?;
    let pde = entry_mut(pd, 1, virt).ok_or(PagingError::NotMapped)?;
    if !pde.is_present()
    {
        return Err(PagingError::NotMapped);
    }
    if pde.0 & LARGE_PAGE != 0
    {
        let table_pa = take_table().ok_or(PagingError::OutOfFrames)?;
        // SAFETY: the frame is the caller's alone, reached through the direct
        // map, and no table names it yet.
        let table = unsafe { table_at(phys_to_virt(table_pa)) };
        split_chunk_entries(table, pde.phys_addr() & !(LARGE_PAGE_SIZE - 1));
        // The entries are written before the directory names the table, so a
        // walk through the new entry finds them.
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
        *pde = PageTableEntry::new_table(table_pa);
    }
    // SAFETY: the directory entry names a live leaf table (split above, or
    // by an earlier edit or the Phase 3 build).
    let pt = unsafe { table_at(phys_to_virt(pde.phys_addr())) };
    *entry_mut(pt, 0, virt).ok_or(PagingError::NotMapped)? = leaf;
    Ok(())
}

/// Map the direct-map page at `virt` to `phys` read-write again, closing a
/// hole [`hole_direct_map_page`] left or ending the shadow stack
/// [`shadow_direct_map_page`] made. A hole needs no flush: x86-64 caches no
/// not-present entry ([`CACHES_NOT_PRESENT_ENTRIES`]). A CPU that still caches
/// a shadow stack's read-only translation faults on its first write to the
/// page and takes the spurious-fault retry ([`kernel_write_fault_is_spurious`]);
/// one that runs the page as a kernel stack flushes before it does, by the
/// guard epoch (`mm::stack_guard`).
///
/// # Safety
/// `virt` is `direct_map_base() + phys`, holed by [`hole_direct_map_page`] or
/// made a shadow stack by [`shadow_direct_map_page`]; the caller serialises
/// every direct-map edit.
#[cfg(not(test))]
pub unsafe fn fill_direct_map_page(virt: u64, phys: u64)
{
    use crate::mm::paging::{kernel_root_table_pa, phys_to_virt};

    let root_va = phys_to_virt(kernel_root_table_pa());
    // SAFETY: as in hole_direct_map_page; the hole left a leaf table here.
    if let Some(leaf) = unsafe { descend_existing(root_va, virt, root_level(), 0, phys_to_virt) }
        .and_then(|pt| entry_mut(pt, 0, virt))
    {
        *leaf = PageTableEntry::new_page(phys, DIRECT_RAM);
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
    let Some(pde) = (unsafe { descend_existing(root_va, virt, root_level(), 1, phys_to_virt) })
        .and_then(|pd| entry(pd, 1, virt))
    else
    {
        return false;
    };
    if !pde.is_present() || pde.0 & LARGE_PAGE != 0
    {
        return pde.is_present();
    }
    // SAFETY: a present non-large directory entry names a live leaf table.
    let pt = unsafe { table_at(phys_to_virt(pde.phys_addr())) };
    entry(pt, 0, virt).is_some_and(PageTableEntry::is_present)
}

/// Whether a ring-0 page fault at the kernel address `va`, its error code
/// `error_code`, is stale and resolves on retry after a local flush: an
/// ordinary write ([`write_fault_may_be_stale`]) to a page the kernel's tables
/// map with a writable 4 KiB leaf. That is a write through the read-only
/// translation a CPU kept of a shadow stack [`fill_direct_map_page`] has since
/// made ordinary memory again. A 2 MiB leaf is never stale this way (no shadow
/// stack is one), so only a leaf table is consulted, and a `true` result needs
/// the live leaf to permit the write, so the retry makes progress.
///
/// # Safety
/// Must run at ring 0.
#[cfg(not(test))]
pub unsafe fn kernel_write_fault_is_spurious(va: u64, error_code: u64) -> bool
{
    use crate::mm::paging::{kernel_root_table_pa, phys_to_virt};

    let root_pa = kernel_root_table_pa();
    if root_pa == 0 || !write_fault_may_be_stale(va, error_code)
    {
        return false;
    }
    // SAFETY: the kernel root and its tables are live frames reached through
    // the direct map; a racing edit at worst makes this read report a stale
    // answer, and a wrong `true` faults again on retry into the same check.
    let leaf =
        unsafe { descend_existing(phys_to_virt(root_pa), va, root_level(), 0, phys_to_virt) }
            .and_then(|pt| entry(pt, 0, va));
    leaf.is_some_and(|pte| kernel_leaf_permits_write(pte.0))
}

/// `#PF` error-code bit P: a protection fault, not a missing page.
const PF_ERR_PRESENT: u64 = 1 << 0;
/// `#PF` error-code bit W/R: the access was a write.
const PF_ERR_WRITE: u64 = 1 << 1;
/// `#PF` error-code bit U/S: the access was made from user mode.
const PF_ERR_USER: u64 = 1 << 2;
/// `#PF` error-code bit RSVD: a paging entry has a reserved bit set.
const PF_ERR_RSVD: u64 = 1 << 3;
/// `#PF` error-code bit I/D: the access was an instruction fetch.
const PF_ERR_FETCH: u64 = 1 << 4;
/// `#PF` error-code bit PK: a protection-key violation.
const PF_ERR_PK: u64 = 1 << 5;
/// `#PF` error-code bit SS: the access was a shadow-stack access.
const PF_ERR_SHADOW_STACK: u64 = 1 << 6;

/// Whether a `#PF` with `error_code` at `va` can be a write through a stale
/// read-only translation of a kernel page: a protection fault (P set) by an
/// ordinary (SS clear) supervisor (U/S clear) data (I/D clear) write (W/R set)
/// to a kernel-half address, with no reserved-bit (RSVD) or protection-key
/// (PK) violation, which no flush resolves.
fn write_fault_may_be_stale(va: u64, error_code: u64) -> bool
{
    let wanted = PF_ERR_PRESENT | PF_ERR_WRITE;
    let excluded = PF_ERR_USER | PF_ERR_RSVD | PF_ERR_FETCH | PF_ERR_PK | PF_ERR_SHADOW_STACK;
    va >> 63 == 1 && error_code & (wanted | excluded) == wanted
}

/// Whether the kernel 4 KiB leaf `pte` permits an ordinary supervisor write:
/// present and writable. A shadow-stack leaf is not writable this way.
fn kernel_leaf_permits_write(pte: u64) -> bool
{
    pte & (PRESENT | WRITABLE) == PRESENT | WRITABLE
}

/// Whether a CPU may cache a not-present entry, so that a page made present
/// again can fault on a CPU that kept it until that CPU flushes: never on
/// x86-64.
pub const CACHES_NOT_PRESENT_ENTRIES: bool = false;

/// Invalidate every translation this CPU caches, in every address space:
/// INVPCID's all-context form with tagged TLBs; without them every entry
/// sits under PCID 0 and is not global, so a CR3 reload drops it.
///
/// # Safety
/// Must execute at ring 0.
#[cfg(not(test))]
pub unsafe fn flush_all_contexts()
{
    if crate::mm::tag_allocator::tagging_enabled()
    {
        let desc = InvpcidDescriptor {
            pcid: 0,
            linear_addr: 0,
        };
        // SAFETY: tagging enabled implies CR4.PCIDE on every CPU; the type-2
        // descriptor's fields are ignored and zero.
        unsafe { invpcid(INVPCID_TYPE_ALL_GLOBAL, &desc) };
    }
    else
    {
        // SAFETY: ring 0 (caller contract).
        unsafe { flush_tlb_all() };
    }
}

/// INVPCID type 2: invalidate every translation, global ones included, of
/// every PCID.
const INVPCID_TYPE_ALL_GLOBAL: u64 = 2;

/// Invalidate this CPU's cached translations of the kernel address `virt` in
/// every address-space context.
///
/// The direct map's entries are not global, so with tagged TLBs a CPU caches
/// them under each PCID it has run, and `invlpg` reaches only the loaded one;
/// INVPCID type 2 drops every PCID's (the whole TLB). Without tagging every
/// entry is cached under PCID 0, which `invlpg` reaches.
///
/// # Safety
/// Must execute at ring 0.
#[cfg(not(test))]
pub unsafe fn flush_kernel_page(virt: u64)
{
    if crate::mm::tag_allocator::tagging_enabled()
    {
        // SAFETY: ring 0 (caller contract); with tags this is INVPCID's
        // all-context form.
        unsafe { flush_all_contexts() };
    }
    else
    {
        // SAFETY: ring 0 (caller contract).
        unsafe { flush_page(virt) };
    }
}

/// The leaf bits that select a 4 KiB page's memory type: PWT and PCD (the
/// kernel sets no PAT bit in a leaf).
const MEMORY_TYPE: u64 = PCD | PWT;

/// The bits a permission change keeps from the leaf it rewrites: the memory
/// type and the grant.
const KEPT_BY_PROTECT: u64 = MEMORY_TYPE | GRANT_WRITE | GRANT_EXECUTE;

/// The user leaf a permission change to the rights of `flags` makes of the
/// present user leaf `prior`, or [`PagingError::NotGranted`] when `flags`
/// asks for write or execute that `prior`'s grant lacks.
///
/// The new leaf keeps `prior`'s frame, grant and memory type, whatever
/// `flags.cache` says: an uncacheable device leaf of `SYS_MMIO_MAP`
/// stays uncacheable, which `SYS_THREAD_READ_MEM` and `SYS_THREAD_WRITE_MEM`
/// rely on to refuse device memory (`AddressSpace::copy_user_bytes`), and the
/// grant stays what the installing capability carried.
fn protected_leaf(prior: u64, flags: PageFlags) -> Result<u64, PagingError>
{
    if !user_leaf_grant(prior).admits(flags)
    {
        return Err(PagingError::NotGranted);
    }
    let new = PageTableEntry::new_page(PageTableEntry(prior).phys_addr(), flags).0 | USER;
    Ok((new & !KEPT_BY_PROTECT) | (prior & KEPT_BY_PROTECT))
}

/// Change the permission flags on an existing user-space leaf PTE at `virt`.
///
/// Walks from the root to the PT. Returns `Err(PagingError::NotMapped)` if
/// the page is not present at any level, and `Err(PagingError::NotGranted)`,
/// changing nothing, if `flags` asks for write or execute the leaf's grant
/// lacks. On success, rewrites the leaf PTE with the rights of `flags`
/// ([`protected_leaf`]: the physical address, the USER bit, the grant and the
/// memory type are kept), calls `flush_page`, and returns the
/// [`MapOutcome`](crate::mm::paging::MapOutcome) classifying the rights change
/// (a same-frame rewrite, so never `Fresh`).
///
/// A page of a 2 MiB user leaf whose rights `flags` leaves as they are only
/// sets the leaf's A (and D on a writable leaf), as the rewrite of a 4 KiB
/// leaf does, so a protect of a whole window to the rights it has keeps the
/// large leaf. Any other protect of such a page demotes the leaf first
/// ([`demote_large_leaf`]); [`PagingError::OutOfFrames`] when the demotion
/// finds no frame, which the demotion stack excludes.
///
/// The `bool` beside the outcome says whether the page's window may now be
/// one translation, so worth [`promote_user_window`]: the page is a 4 KiB
/// leaf of a pooled leaf table whose first and last entries are present, and
/// its frame is congruent with `virt` modulo 2 MiB. `false` rules the window
/// out, since every page of a large leaf has both.
///
/// # Safety
/// `root_virt` must be the direct-map virtual address of a valid 4 KiB root
/// frame (PML5 or PML4), `aso` must wrap that page table, and the caller must
/// hold its `pt_lock`. Caller must have validated W^X and rights before
/// calling.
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

    // SAFETY: root_virt is the direct-map VA of a valid user root (caller
    // contract); its reachable child frames are live PT frames.
    let pd = unsafe { descend_existing(root_virt, virt, root_level(), 1, phys_to_virt) }
        .ok_or(PagingError::NotMapped)?;
    let slot = entry_mut(pd, 1, virt).ok_or(PagingError::NotMapped)?;
    let table_pa = if is_user_large_leaf(*slot)
    {
        let member = large_leaf_member(slot.0, virt);
        let protected = protected_leaf(member, flags)?;
        if protected & !LEAF_OWN == member & !LEAF_OWN
        {
            // The leaf reads accessed after a protect, as a rewritten 4 KiB
            // leaf does (memory-internals.md § Accessed Bits).
            let own = leaf_own_bits(slot.0, protected);
            leaf_word(slot).fetch_or(own, Ordering::Relaxed);
            return Ok((classify_user_map(member, member), false));
        }
        // SAFETY: pt_lock is held and aso wraps this table (caller's
        // contract); the slot holds a user large leaf.
        unsafe { demote_large_leaf(slot, aso) }.ok_or(PagingError::OutOfFrames)?
    }
    else if names_table(*slot, 1)
    {
        slot.phys_addr()
    }
    else
    {
        return Err(PagingError::NotMapped);
    };
    let pooled = slot.0 & POOLED_TABLE != 0;
    // SAFETY: the entry names a live leaf table, reached through the direct map.
    let pt = unsafe { table_at(phys_to_virt(table_pa)) };
    let leaf = entry_mut(pt, 0, virt).ok_or(PagingError::NotMapped)?;
    if !leaf.is_present()
    {
        return Err(PagingError::NotMapped);
    }

    let prior = leaf.0;
    let new_pte = PageTableEntry(protected_leaf(prior, flags)?);
    *leaf = new_pte;

    // SAFETY: invlpg flushes TLB entry for specified VA; architecture primitive.
    unsafe { flush_page(virt) };
    let may_promote = pooled
        && (virt ^ new_pte.phys_addr()) & (LARGE_LEAF_BYTES - 1) == 0
        && [0, LARGE_LEAF_PAGES - 1]
            .iter()
            .all(|&i| pt.get(i).is_some_and(|e| e.is_present()));
    Ok((classify_user_map(prior, new_pte.0), may_promote))
}

/// Translate a user virtual address to its mapped physical address and raw PTE.
///
/// Walks from the root to the PT without modifying any entry or flushing the
/// TLB. Returns `Some((phys_addr, raw_pte_bits))` if the page is present at
/// every level, or `None` if any level is not present.
///
/// A page of a 2 MiB user leaf translates to its frame in the window, with the
/// bits of the 4 KiB leaf the large leaf stands for ([`large_leaf_member`]),
/// so every caller reads the leaf the page would have without the promotion.
/// Any other leaf above a PT (the direct map's 2 MiB leaves, reached through a
/// kernel-half VA) yields `None`: its frame holds data, not a page table.
///
/// # Safety
/// `root_virt` must be the direct-map virtual address of a valid 4 KiB root
/// frame (PML5 or PML4).
#[cfg(not(test))]
pub unsafe fn translate_user_page(root_virt: u64, virt: u64) -> Option<(u64, u64)>
{
    // SAFETY: root_virt is the direct-map VA of a valid root at the active
    // depth (caller contract), and every table frame a present non-leaf entry
    // names is reachable through the direct map at `phys_to_virt` of its
    // physical address.
    let leaf = unsafe {
        walk_to_4k_leaf(
            root_virt,
            root_level(),
            virt,
            crate::mm::paging::phys_to_virt,
        )
    }?;
    Some((leaf.phys_addr(), leaf.0))
}

/// Walk from the table at `root_virt`, a root at level `top` (4 for a PML5,
/// 3 for a PML4), down to the PT for `virt`, reading each entry in place and
/// reaching each next table at `to_virt(phys)`.
///
/// Returns the present 4 KiB leaf, the 4 KiB leaf a 2 MiB user leaf stands for
/// at `virt` ([`large_leaf_member`]), or `None` when an entry on the path is
/// not present or a PDPT or PD entry is another large leaf (PS set): its frame
/// holds data, not entries, so the walk never reads it as a table.
///
/// # Safety
/// `root_virt` must address a readable 512-entry table at level `top`, and
/// `to_virt` must map the physical address of every table a present non-leaf
/// entry on the path names to a readable address of that table.
unsafe fn walk_to_4k_leaf(
    root_virt: u64,
    top: usize,
    virt: u64,
    to_virt: impl Fn(u64) -> u64,
) -> Option<PageTableEntry>
{
    let mut table = root_virt;
    for level in (1..=top).rev()
    {
        // SAFETY: `table` is the root (caller contract) or `to_virt` of the table
        // a present non-leaf entry named (the check below), readable per the
        // caller contract; the index is < 512.
        let e = unsafe { read_entry(table, table_index(level, virt)) };
        if level == 1 && is_user_large_leaf(e)
        {
            return Some(PageTableEntry(large_leaf_member(e.0, virt)));
        }
        if !names_table(e, level)
        {
            return None;
        }
        table = to_virt(e.phys_addr());
    }
    // SAFETY: as above; `table` is the PT the PD entry named.
    let leaf = unsafe { read_entry(table, table_index(0, virt)) };
    leaf.is_present().then_some(leaf)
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

// ── Shootdown-elision classification ──────────────────────────────────────────

/// Classify a leaf-PTE rewrite (`prior` → `new`) into a
/// [`MapOutcome`](crate::mm::paging::MapOutcome) for shootdown elision.
///
/// `prior`/`new` are raw x86-64 leaf PTE bits (`new` is presumed present). The
/// classes and why each is safe are defined in
/// [memory-internals.md](../../../docs/memory-internals.md) § SMP TLB Shootdown.
fn classify_user_map(prior: u64, new: u64) -> crate::mm::paging::MapOutcome
{
    use crate::mm::paging::MapOutcome;

    if prior & PRESENT == 0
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

/// Whether `new` grants every user access `prior` granted (x86-64 leaf bits).
///
/// On x86-64 every present user page is readable, so only W (WRITABLE) and X
/// (NX clear) can narrow.
fn map_rights_superset(new: u64, prior: u64) -> bool
{
    // W: if prior was writable, new must be writable.
    let w_ok = prior & WRITABLE == 0 || new & WRITABLE != 0;
    // X: if prior was executable (NX clear), new must be executable (NX clear).
    let x_ok = prior & NO_EXECUTE != 0 || new & NO_EXECUTE == 0;
    w_ok && x_ok
}

// ── Spurious-fault classification ─────────────────────────────────────────────

/// Whether a leaf PTE grants a user-mode `access`.
///
/// A user page fault is *spurious* (stale TLB) only when the live PTE is
/// present, user-accessible, and already grants the access — on x86 every
/// present page is readable, so a load needs only presence; a store needs
/// `WRITABLE`; a fetch needs NX clear.
fn pte_permits_user_access(pte: u64, access: UserAccess) -> bool
{
    if pte & PRESENT == 0 || pte & USER == 0
    {
        return false;
    }
    match access
    {
        UserAccess::Load => true,
        UserAccess::Store => pte & WRITABLE != 0,
        UserAccess::Fetch => pte & NO_EXECUTE == 0,
    }
}

/// The access a user leaf PTE (from [`translate_user_page`]) grants, or
/// `None` when it is not present or not user-accessible. `readable` is always
/// set, since x86-64 has no read-disable bit; `executable` is NX clear; and
/// `cache` reads PWT and PCD back under the power-on PAT layout the kernel
/// holds (`memory_type_bits`): PWT alone is write-through, and PCD, with PWT
/// or without (UC-), uncacheable.
pub fn user_leaf_flags(pte: u64) -> Option<PageFlags>
{
    if pte & PRESENT == 0 || pte & USER == 0
    {
        return None;
    }
    Some(PageFlags {
        readable: true,
        writable: pte & WRITABLE != 0,
        executable: pte & NO_EXECUTE == 0,
        cache: memory_type_of(pte),
    })
}

/// Classify a userspace page fault at `va` as a spurious stale-TLB fault.
///
/// Walks the *current* (CR3) page tables for `va` and returns `true` iff `va`
/// is mapped, user-accessible, and the live leaf PTE permits `access`, the
/// faulting access — meaning the fault must be a stale TLB entry the CPU
/// resolves on retry after a local `invlpg`. Returns `false` for any genuine
/// fault (unmapped, or the live mapping still forbids the access); the caller
/// then delivers the fault to the thread's fault handler or, with none bound,
/// kills the thread (see [fault-handling.md](../../../../../docs/fault-handling.md)).
/// Because a `true` result requires the live PTE to grant the access (and x86
/// updates A/D in hardware), the retried instruction is guaranteed to make
/// progress — no retry counter is needed.
///
/// A `va` at or above [`user_va_top`] (the unmappable top user page and the
/// kernel half) is never a user mapping, so it is never a stale-TLB fault: it
/// returns `false` without walking the tables
/// ([`fault_is_spurious_given`]).
///
/// # Safety
/// Must run at ring 0 in the faulting thread's context, i.e. before CR3 has
/// been changed by a context switch.
#[cfg(not(test))]
pub unsafe fn user_fault_is_spurious(va: u64, access: UserAccess) -> bool
{
    fault_is_spurious_given(va, access, |va| {
        // SAFETY: ring 0; reads CR3 to recover the active page-table root.
        let root_phys = unsafe { read_root_phys() };
        let root_virt = crate::mm::paging::phys_to_virt(root_phys);
        // SAFETY: root_virt is the direct-map VA of the active root.
        unsafe { translate_user_page(root_virt, va) }.map(|(_pa, pte)| pte)
    })
}

/// The `FAULT_ACCESS_PRESENT` bit a fault message carries for a fault at the
/// user address `va` that no `#PF` error code describes (a kernel copy's,
/// delivered by the syscall dispatcher): whether the live tables map `va`, as
/// the error code's P bit would report for the same access from user mode.
///
/// # Safety
/// Must run at ring 0 in the faulting thread's context, with its CR3 active.
#[cfg(not(test))]
pub unsafe fn copy_fault_present(va: u64) -> bool
{
    if va >= user_va_top()
    {
        return false;
    }
    // SAFETY: ring 0; reads CR3 to recover the active page-table root.
    let root_phys = unsafe { read_root_phys() };
    let root_virt = crate::mm::paging::phys_to_virt(root_phys);
    // SAFETY: root_virt is the direct-map VA of the active root.
    unsafe { translate_user_page(root_virt, va) }.is_some()
}

/// The decision of [`user_fault_is_spurious`], with the live leaf PTE of a `va`
/// below [`user_va_top`] supplied by `live_leaf` (`None` when `va` is
/// unmapped). `live_leaf` is not called for a `va` at or above it.
fn fault_is_spurious_given(
    va: u64,
    access: UserAccess,
    live_leaf: impl FnOnce(u64) -> Option<u64>,
) -> bool
{
    if va >= user_va_top()
    {
        return false;
    }
    live_leaf(va).is_some_and(|pte| pte_permits_user_access(pte, access))
}

// ── TLB flush operations ──────────────────────────────────────────────────────

/// Flush all TLB entries by reloading CR3.
///
/// Invalidates all non-global TLB entries for the current address space.
/// Used by the TLB shootdown IPI handler.
///
/// # Safety
/// Must be called at ring 0. Caller must ensure this CPU is not in the middle
/// of a page table walk that would be invalidated by the flush.
#[cfg(not(test))]
pub unsafe fn flush_tlb_all()
{
    // SAFETY: CR3 is readable and writable at ring 0; reloading CR3 with its
    // current value is the standard x86-64 TLB flush mechanism.
    unsafe {
        core::arch::asm!(
            "mov {tmp}, cr3",
            "mov cr3, {tmp}",
            tmp = out(reg) _,
            options(nostack, preserves_flags),
        );
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;

    // ── Direct-map split ──────────────────────────────────────────────────────

    // The defect caught: split entries with other flags than the large
    // direct-map leaf they replace (read-only, executable, uncacheable, or a
    // stray PS bit), which would change every direct-map access in the chunk.
    #[test]
    fn a_split_chunk_maps_its_pages_read_write_no_execute_write_back()
    {
        let chunk = 0x4020_0000;
        let mut table = [PageTableEntry(0); 512];
        split_chunk_entries(&mut table, chunk);
        for (i, e) in table.iter().enumerate()
        {
            assert_eq!(e.phys_addr(), chunk + (i as u64) * 4096);
            assert!(e.is_present() && e.0 & WRITABLE != 0 && e.0 & NO_EXECUTE != 0);
            assert_eq!(e.0 & (PCD | PWT | LARGE_PAGE), 0);
        }
    }

    // ── PTE construction ──────────────────────────────────────────────────────

    #[test]
    fn new_table_sets_present_and_writable()
    {
        let pte = PageTableEntry::new_table(0x1000);
        assert!(pte.is_present());
        assert!(pte.0 & WRITABLE != 0);
    }

    #[test]
    fn new_table_clears_no_execute()
    {
        let pte = PageTableEntry::new_table(0x1000);
        assert_eq!(pte.0 & NO_EXECUTE, 0);
    }

    #[test]
    fn new_page_rx_sets_present_clears_writable_clears_nx()
    {
        let flags = PageFlags {
            readable: true,
            writable: false,
            executable: true,
            cache: CacheMode::WriteBack,
        };
        let pte = PageTableEntry::new_page(0x2000, flags);
        assert!(pte.is_present());
        assert_eq!(pte.0 & WRITABLE, 0);
        assert_eq!(pte.0 & NO_EXECUTE, 0);
    }

    #[test]
    fn new_page_rw_sets_present_sets_writable_sets_nx()
    {
        let flags = PageFlags {
            readable: true,
            writable: true,
            executable: false,
            cache: CacheMode::WriteBack,
        };
        let pte = PageTableEntry::new_page(0x3000, flags);
        assert!(pte.is_present());
        assert!(pte.0 & WRITABLE != 0);
        assert!(pte.0 & NO_EXECUTE != 0);
    }

    #[test]
    fn new_page_uncacheable_sets_pcd_pwt()
    {
        let flags = PageFlags {
            readable: true,
            writable: false,
            executable: false,
            cache: CacheMode::Uncacheable,
        };
        let pte = PageTableEntry::new_page(0x4000, flags);
        assert!(pte.0 & PCD != 0, "PCD must be set for uncacheable");
        assert!(pte.0 & PWT != 0, "PWT must be set for uncacheable");
    }

    // Defect caught: an encoder whose PWT and PCD bits select, under the
    // IA32_PAT layout every CPU is held to, another type than the one asked
    // for (a write-back RAM leaf made uncacheable, an MMIO leaf cached).
    #[test]
    fn each_memory_type_selects_its_entry_of_the_pat_layout()
    {
        /// The PAT memory-type encodings (Intel SDM Vol. 3A, PAT).
        const WB: u64 = 6;
        const WT: u64 = 4;
        const UC: u64 = 0;
        for (cache, want) in [
            (CacheMode::WriteBack, WB),
            (CacheMode::WriteThrough, WT),
            (CacheMode::Uncacheable, UC),
        ]
        {
            let bits = memory_type_bits(cache);
            let index = u64::from(bits & PWT != 0) | (u64::from(bits & PCD != 0) << 1);
            let entry = (super::super::cpu::PAT_LAYOUT >> (index * 8)) & 0xFF;
            assert_eq!(entry, want, "{cache:?}");
        }
    }

    // Defect caught: a write-through leaf encoded with PCD (an uncached type,
    // a slower log path) or without PWT (write-back, whose stores a reset
    // loses in the caches), in a 4 KiB or a 2 MiB leaf.
    #[test]
    fn write_through_sets_pwt_alone_in_both_leaf_sizes()
    {
        let flags = PageFlags {
            readable: true,
            writable: true,
            executable: false,
            cache: CacheMode::WriteThrough,
        };
        for pte in [
            PageTableEntry::new_page(0x4000, flags),
            PageTableEntry::new_large_page(0x20_0000, flags),
        ]
        {
            assert_eq!(pte.0 & (PCD | PWT), PWT);
        }
        assert_eq!(
            memory_type_of(PageTableEntry::new_page(0x4000, flags).0),
            CacheMode::WriteThrough
        );
    }

    #[test]
    fn new_page_cacheable_clears_pcd_pwt()
    {
        let flags = PageFlags {
            readable: true,
            writable: false,
            executable: false,
            cache: CacheMode::WriteBack,
        };
        let pte = PageTableEntry::new_page(0x4000, flags);
        assert_eq!(pte.0 & PCD, 0, "PCD must be clear for cacheable");
        assert_eq!(pte.0 & PWT, 0, "PWT must be clear for cacheable");
    }

    #[test]
    fn new_large_page_sets_ps_bit()
    {
        let flags = PageFlags {
            readable: true,
            writable: true,
            executable: false,
            cache: CacheMode::WriteBack,
        };
        let pte = PageTableEntry::new_large_page(0x20_0000, flags);
        assert!(pte.0 & LARGE_PAGE != 0);
    }

    #[test]
    fn new_leaves_read_accessed_until_a_harvest_clears_it()
    {
        let flags = PageFlags {
            readable: true,
            writable: true,
            executable: false,
            cache: CacheMode::WriteBack,
        };
        assert!(PageTableEntry::new_page(0x3000, flags).0 & ACCESSED != 0);
        assert!(PageTableEntry::new_large_page(0x20_0000, flags).0 & ACCESSED != 0);
        assert!(PageTableEntry::new_shadow_stack_page(0x3000).0 & ACCESSED != 0);
    }

    #[test]
    fn phys_addr_masks_out_flag_bits()
    {
        let pte = PageTableEntry::new_table(0xDEAD_B000);
        assert_eq!(pte.phys_addr(), 0xDEAD_B000);
    }

    #[test]
    fn is_present_false_for_zero_entry()
    {
        let pte = PageTableEntry(0);
        assert!(!pte.is_present());
    }

    // The defect caught: a direct-map entry with the Global bit (bit 8), which
    // the CR3 reload that is `flush_all_contexts` without tagged TLBs leaves in
    // the TLB, so a CPU the guard epoch says is up to date would keep a stale
    // translation (`mm::stack_guard`).
    #[test]
    fn no_entry_the_kernel_builds_is_global()
    {
        const GLOBAL: u64 = 1 << 8;
        for cache in [CacheMode::WriteBack, CacheMode::Uncacheable]
        {
            for (writable, executable) in [(false, false), (false, true), (true, false)]
            {
                let flags = PageFlags {
                    readable: true,
                    writable,
                    executable,
                    cache,
                };
                assert_eq!(PageTableEntry::new_page(0x3000, flags).0 & GLOBAL, 0);
                assert_eq!(
                    PageTableEntry::new_large_page(0x20_0000, flags).0 & GLOBAL,
                    0
                );
            }
        }
        assert_eq!(PageTableEntry::new_table(0x3000).0 & GLOBAL, 0);
        assert_eq!(PageTableEntry::new_shadow_stack_page(0x3000).0 & GLOBAL, 0);
    }

    // ── Shadow stacks ─────────────────────────────────────────────────────────

    // The defect caught: a shadow-stack leaf that an ordinary store can write
    // (R/W set), that the processor does not take for a shadow stack (Dirty
    // clear), that user mode reaches, that executes, or that is not
    // write-back.
    #[test]
    fn a_shadow_stack_leaf_is_present_read_only_dirty_supervisor_nx_write_back()
    {
        let pte = PageTableEntry::new_shadow_stack_page(0x0012_3000);
        assert_eq!(pte.phys_addr(), 0x0012_3000);
        assert!(pte.is_present());
        assert_eq!(pte.0 & WRITABLE, 0);
        assert_ne!(pte.0 & DIRTY, 0);
        assert_eq!(pte.0 & USER, 0);
        assert_ne!(pte.0 & NO_EXECUTE, 0);
        assert_eq!(pte.0 & (PCD | PWT | LARGE_PAGE), 0);
        assert!(!kernel_leaf_permits_write(pte.0));
    }

    const KERNEL_VA: u64 = 0xffff_8000_0012_3000;

    // The defect caught: a retry for a fault that is no stale read-only
    // translation (a missing page, a load, a user access, a reserved-bit or
    // protection-key violation, a fetch, a shadow-stack access, or a user
    // address), which would loop on a genuine fault.
    #[test]
    fn only_an_ordinary_supervisor_write_to_a_present_kernel_page_may_be_stale()
    {
        let write = PF_ERR_PRESENT | PF_ERR_WRITE;
        assert!(write_fault_may_be_stale(KERNEL_VA, write));
        assert!(!write_fault_may_be_stale(KERNEL_VA, PF_ERR_WRITE));
        assert!(!write_fault_may_be_stale(KERNEL_VA, PF_ERR_PRESENT));
        assert!(!write_fault_may_be_stale(KERNEL_VA, write | PF_ERR_USER));
        assert!(!write_fault_may_be_stale(KERNEL_VA, write | PF_ERR_RSVD));
        assert!(!write_fault_may_be_stale(KERNEL_VA, write | PF_ERR_FETCH));
        assert!(!write_fault_may_be_stale(KERNEL_VA, write | PF_ERR_PK));
        assert!(!write_fault_may_be_stale(
            KERNEL_VA,
            write | PF_ERR_SHADOW_STACK
        ));
        assert!(!write_fault_may_be_stale(0x0000_7fff_0000_0000, write));
    }

    // The defect caught: a retry when the live leaf still forbids the write
    // (a shadow stack, or a read-only page), which re-faults for ever.
    #[test]
    fn a_stale_write_needs_a_live_writable_leaf()
    {
        let ram = PageTableEntry::new_page(0x0012_3000, DIRECT_RAM);
        assert!(kernel_leaf_permits_write(ram.0));
        assert!(!kernel_leaf_permits_write(ram.0 & !WRITABLE));
        assert!(!kernel_leaf_permits_write(ram.0 & !PRESENT));
    }

    // ── Entry classification ──────────────────────────────────────────────────

    #[test]
    fn large_page_leaf_names_no_table_at_the_pdpt_and_pd_levels_only()
    {
        let table = PageTableEntry::new_table(0x1000);
        let large = PageTableEntry(table.0 | LARGE_PAGE);
        for level in 1..=4
        {
            assert!(names_table(table, level), "level {level}");
        }
        // PS marks a 2 MiB (PD) or 1 GiB (PDPT) leaf; PML4 and PML5 entries
        // have no PS bit, so a set bit 7 there does not make a leaf.
        assert!(!names_table(large, 1));
        assert!(!names_table(large, 2));
        assert!(names_table(large, 3));
        assert!(names_table(large, 4));
        assert!(!names_table(PageTableEntry(0), 3));
    }

    // ── Spurious-fault classification ──────────────────────────────────────────

    #[test]
    fn permits_read_of_present_user_page()
    {
        let pte = PRESENT | USER | NO_EXECUTE; // R-- (NX, not writable)
        assert!(pte_permits_user_access(pte, UserAccess::Load));
    }

    #[test]
    fn permits_write_only_when_writable()
    {
        let ro = PRESENT | USER | NO_EXECUTE;
        let rw = PRESENT | USER | WRITABLE | NO_EXECUTE;
        assert!(!pte_permits_user_access(ro, UserAccess::Store));
        assert!(pte_permits_user_access(rw, UserAccess::Store));
    }

    #[test]
    fn permits_fetch_only_when_executable()
    {
        let nx = PRESENT | USER | NO_EXECUTE;
        let exec = PRESENT | USER; // NX clear
        assert!(!pte_permits_user_access(nx, UserAccess::Fetch));
        assert!(pte_permits_user_access(exec, UserAccess::Fetch));
    }

    #[test]
    fn rejects_non_user_and_absent_pages()
    {
        // Present + writable but supervisor-only: a user access is genuine.
        let kernel = PRESENT | WRITABLE;
        assert!(!pte_permits_user_access(kernel, UserAccess::Load));
        // Not present: genuine fault regardless of other bits.
        let absent = USER | WRITABLE;
        assert!(!pte_permits_user_access(absent, UserAccess::Load));
    }

    // Defect caught: a decoder that let a supervisor or absent leaf through
    // would let SYS_THREAD_READ_MEM read a page the thread cannot reach, and one
    // that misread NX, R/W or the cache bits would skip the instruction-cache
    // sync, permit a text write without THREAD_MEM_TEXT, or read device memory
    // through the direct map.
    #[test]
    fn a_user_leaf_decodes_to_its_access_and_memory_type()
    {
        assert!(user_leaf_flags(PRESENT | WRITABLE).is_none());
        assert!(user_leaf_flags(USER | WRITABLE).is_none());
        let rx = user_leaf_flags(PRESENT | USER).unwrap();
        assert!(rx.readable && rx.executable && !rx.writable && rx.cache == CacheMode::WriteBack);
        let rw = user_leaf_flags(PRESENT | USER | WRITABLE | NO_EXECUTE).unwrap();
        assert!(rw.writable && !rw.executable);
        let uc = user_leaf_flags(PRESENT | USER | NO_EXECUTE | PCD | PWT).unwrap();
        assert_eq!(uc.cache, CacheMode::Uncacheable);
        let uc_minus = user_leaf_flags(PRESENT | USER | NO_EXECUTE | PCD).unwrap();
        assert_eq!(uc_minus.cache, CacheMode::Uncacheable);
        let wt = user_leaf_flags(PRESENT | USER | NO_EXECUTE | PWT).unwrap();
        assert_eq!(wt.cache, CacheMode::WriteThrough);
    }

    // Defect caught: a protect that rebuilt the leaf from its new rights alone
    // would turn an uncacheable device leaf write-back, so SYS_THREAD_READ_MEM
    // would take the device frame for RAM and copy it through the direct map;
    // and one that kept other bits of the old leaf would keep its old rights.
    #[test]
    fn a_rights_change_keeps_the_leaf_memory_type()
    {
        let phys = 0x8_0000;
        let read_only = PageFlags {
            readable: true,
            writable: false,
            executable: false,
            cache: CacheMode::WriteBack,
        };
        let device_flags = PageFlags {
            writable: true,
            cache: CacheMode::Uncacheable,
            ..read_only
        };
        let device = new_user_leaf(phys, device_flags, LeafGrant::of(device_flags)).0;
        let protected = protected_leaf(device, read_only).unwrap();
        let flags = user_leaf_flags(protected).unwrap();
        assert!(flags.cache == CacheMode::Uncacheable && !flags.writable);
        assert_eq!(PageTableEntry(protected).phys_addr(), phys);

        let ram = new_user_leaf(phys, read_only, LeafGrant::default()).0;
        let protected = protected_leaf(
            ram,
            PageFlags {
                cache: CacheMode::Uncacheable,
                ..read_only
            },
        )
        .unwrap();
        assert_eq!(
            user_leaf_flags(protected).unwrap().cache,
            CacheMode::WriteBack
        );
    }

    // Defect caught (#868): a permission change that let a leaf take write or
    // execute its installing capability lacked, so a read-only Mmio or Memory
    // mapping turned writable or executable through any other Memory
    // capability; one that dropped the grant, so a narrowing lost the rights
    // a later protect may take back; or a grant kept in bits the processor
    // reads (the frame, the rights, the memory type).
    #[test]
    fn a_rights_change_stays_within_the_leaf_grant_and_keeps_it()
    {
        let phys = 0x9_0000;
        let rights = |writable, executable| PageFlags {
            readable: true,
            writable,
            executable,
            cache: CacheMode::WriteBack,
        };
        let read_only = rights(false, false);
        let write = LeafGrant {
            writable: true,
            executable: false,
        };
        let exec = LeafGrant {
            writable: false,
            executable: true,
        };

        // A Map-only leaf: no widening at all, a read-only rewrite taken.
        let map_only = new_user_leaf(phys, read_only, LeafGrant::default()).0;
        assert_eq!(map_only & (GRANT_WRITE | GRANT_EXECUTE), 0);
        assert_eq!(
            protected_leaf(map_only, rights(true, false)),
            Err(PagingError::NotGranted)
        );
        assert_eq!(
            protected_leaf(map_only, rights(false, true)),
            Err(PagingError::NotGranted)
        );
        assert_eq!(protected_leaf(map_only, read_only), Ok(map_only));

        // A read-only leaf of a Write-bearing capability widens to write, not
        // to execute, and keeps its grant across a narrowing and back.
        let rw_cap = new_user_leaf(phys, read_only, write).0;
        assert_eq!(user_leaf_grant(rw_cap), write);
        let widened = protected_leaf(rw_cap, rights(true, false)).unwrap();
        assert!(user_leaf_flags(widened).unwrap().writable);
        assert_eq!(user_leaf_grant(widened), write);
        assert_eq!(
            protected_leaf(rw_cap, rights(false, true)),
            Err(PagingError::NotGranted)
        );
        let narrowed = protected_leaf(widened, read_only).unwrap();
        assert_eq!(narrowed, rw_cap);

        // An Execute-bearing one widens to execute only.
        let rx_cap = new_user_leaf(phys, read_only, exec).0;
        assert!(
            user_leaf_flags(protected_leaf(rx_cap, rights(false, true)).unwrap())
                .unwrap()
                .executable
        );
        assert_eq!(
            protected_leaf(rx_cap, rights(true, false)),
            Err(PagingError::NotGranted)
        );

        // The grant bits change no hardware-read field of the leaf.
        let both = new_user_leaf(phys, rights(true, false), LeafGrant::of(rights(true, true))).0;
        let plain = new_user_leaf(phys, rights(true, false), LeafGrant::default()).0;
        assert_eq!(both & !(GRANT_WRITE | GRANT_EXECUTE), plain);
        assert_eq!(PageTableEntry(both).phys_addr(), phys);
        assert_eq!(GRANT_WRITE & PHYS_MASK, 0);
        assert_eq!(GRANT_EXECUTE & PHYS_MASK, 0);
    }

    #[test]
    fn kernel_half_fault_is_never_spurious_even_when_the_lookup_permits()
    {
        let permitting = |_| Some(PRESENT | USER | WRITABLE);
        let floor = PagingDepth::Four.kernel_va_base();
        let kernel_half = [user_va_top(), floor, floor + (1 << 30), u64::MAX];
        for va in kernel_half
        {
            assert!(!fault_is_spurious_given(va, UserAccess::Store, permitting));
        }
    }

    #[test]
    fn user_half_fault_is_spurious_only_when_the_live_leaf_permits()
    {
        let read_only = |_| Some(PRESENT | USER | NO_EXECUTE);
        let unmapped = |_| None;
        let va = 0x40_0000;
        assert!(fault_is_spurious_given(va, UserAccess::Load, read_only));
        assert!(!fault_is_spurious_given(va, UserAccess::Store, read_only));
        assert!(!fault_is_spurious_given(va, UserAccess::Load, unmapped));
    }

    // ── Host page-table frames ────────────────────────────────────────────────

    /// A page-table frame on the host heap; its host address stands for its
    /// physical address (host addresses lie below bit 52, so `PHYS_MASK` keeps
    /// them), and the walks reach it through an identity translation.
    #[repr(C, align(4096))]
    struct Table([PageTableEntry; 512]);

    /// Host frames for the walk and descent tests: each address is taken from
    /// a `&mut` borrow once its box sits in its final heap place, and the
    /// tests reach the frames only through those addresses until the boxes
    /// drop, so a walk may read and a descent write through them (`table_at`
    /// forms `&mut`).
    struct Frames
    {
        _boxes: Vec<Box<Table>>,
        addrs: Vec<u64>,
    }

    fn frames(count: usize) -> Frames
    {
        let mut boxes: Vec<Box<Table>> = (0..count)
            .map(|_| Box::new(Table([PageTableEntry(0); 512])))
            .collect();
        let addrs = boxes
            .iter_mut()
            .map(|t| core::ptr::from_mut::<Table>(t) as u64)
            .collect();
        Frames {
            _boxes: boxes,
            addrs,
        }
    }

    impl Frames
    {
        /// Write `e` at `index` of this set's frame at `table`.
        ///
        /// # Panics
        /// When `table` is not one of this set's addresses.
        fn set_entry(&self, table: u64, index: usize, e: PageTableEntry)
        {
            assert!(self.addrs.contains(&table), "not a frame of this set");
            // SAFETY: `table` is one of this set's addresses (checked above):
            // a live host frame with write provenance, alive while `self` is.
            // The tests reach the frames only through these addresses and
            // hold no reference into one across this call, so the `&mut`
            // `table_at` forms is the only one.
            unsafe { table_at(table)[index] = e };
        }
    }

    /// The address of the table `table` refers to.
    fn addr_of(table: &[PageTableEntry; 512]) -> u64
    {
        core::ptr::from_ref(table) as u64
    }

    const DEPTHS: [PagingDepth; 2] = [PagingDepth::Four, PagingDepth::Five];

    /// The 4-level VA sits below `1 << 47`; the 5-level one above it, with a
    /// non-zero PML5 index, so a walk that skipped the PML5 or read the wrong
    /// bits for it would leave the path.
    fn va_for(depth: PagingDepth) -> u64
    {
        match depth
        {
            PagingDepth::Four => 0x7F_4060_3000u64,
            PagingDepth::Five => 0x00F0_7F40_6060_3000u64,
        }
    }

    // ── User-page walk ────────────────────────────────────────────────────────

    /// A user VA and the path from a root at `depth` to it: `top` frames, root
    /// first and the PD last, each linked to the next at `va`; the PD entry is
    /// left for the test to fill. Two more frames follow them: the PT, and the
    /// bait, every entry of which is a present, user, writable "leaf", so a
    /// walk that read a large leaf's frame (the bait) as a page table would
    /// return a permitting entry.
    struct Path
    {
        va: u64,
        top: usize,
        f: Frames,
    }

    impl Path
    {
        fn root(&self) -> u64
        {
            self.f.addrs[0]
        }

        fn pdpt(&self) -> u64
        {
            self.f.addrs[self.top - 2]
        }

        fn pd(&self) -> u64
        {
            self.f.addrs[self.top - 1]
        }

        fn pt(&self) -> u64
        {
            self.f.addrs[self.top]
        }

        fn bait(&self) -> u64
        {
            self.f.addrs[self.top + 1]
        }
    }

    fn path(depth: PagingDepth) -> Path
    {
        let va = va_for(depth);
        let top = depth.levels() - 1;
        let p = Path {
            va,
            top,
            f: frames(top + 2),
        };
        let lure = PageTableEntry(PRESENT | USER | WRITABLE | (p.bait() & PHYS_MASK));
        for index in 0..512
        {
            p.f.set_entry(p.bait(), index, lure);
        }
        for (i, level) in (2..=top).rev().enumerate()
        {
            let child = PageTableEntry(PageTableEntry::new_table(p.f.addrs[i + 1]).0 | USER);
            p.f.set_entry(p.f.addrs[i], table_index(level, va), child);
        }
        p
    }

    fn walk(p: &Path) -> Option<PageTableEntry>
    {
        // SAFETY: every table on the path is a live host frame reached through
        // its `Frames` address (identity translation), and no reference to
        // any of them is live while the walk reads.
        unsafe { walk_to_4k_leaf(p.root(), p.top, p.va, |pa| pa) }
    }

    #[test]
    fn walk_reaches_a_present_4k_leaf_at_either_depth()
    {
        for depth in DEPTHS
        {
            let p = path(depth);
            let leaf = PageTableEntry(PRESENT | USER | 0x1234_5000);
            p.f.set_entry(p.pt(), table_index(0, p.va), leaf);
            let pt = PageTableEntry(PageTableEntry::new_table(p.pt()).0 | USER);
            p.f.set_entry(p.pd(), table_index(1, p.va), pt);
            assert_eq!(walk(&p).map(|e| e.0), Some(leaf.0), "{depth:?}");
            p.f.set_entry(p.pt(), table_index(0, p.va), PageTableEntry(0));
            assert!(walk(&p).is_none(), "{depth:?}");
        }
    }

    #[test]
    fn walk_stops_at_a_supervisor_large_pd_leaf()
    {
        // The leaf names the bait frame itself (not 2 MiB-aligned, which only
        // the hardware would care about), so a walk that read it as a PT would
        // return the bait's permitting entry.
        for depth in DEPTHS
        {
            let p = path(depth);
            let large = PageTableEntry(PRESENT | WRITABLE | LARGE_PAGE | (p.bait() & PHYS_MASK));
            p.f.set_entry(p.pd(), table_index(1, p.va), large);
            assert!(walk(&p).is_none(), "{depth:?}");
        }
    }

    // The defects caught: a walk that reads a user large leaf's frame as a PT
    // (it would return the bait's entry), or returns the leaf itself (PS set,
    // the window's base frame) instead of the 4 KiB leaf it stands for at the
    // address.
    #[test]
    fn walk_reads_a_user_large_pd_leaf_as_the_page_it_maps()
    {
        for depth in DEPTHS
        {
            let p = path(depth);
            let base = 0x8000_0000;
            let large = PRESENT | USER | WRITABLE | ACCESSED | NO_EXECUTE | LARGE_PAGE | base;
            p.f.set_entry(p.pd(), table_index(1, p.va), PageTableEntry(large));
            let page = (p.va & (LARGE_LEAF_BYTES - 1)) & PHYS_MASK;
            let want = (large & !LARGE_PAGE & !PHYS_MASK) | base | page;
            assert_eq!(walk(&p).map(|e| e.0), Some(want), "{depth:?}");
        }
    }

    #[test]
    fn walk_stops_at_a_large_pdpt_leaf()
    {
        for depth in DEPTHS
        {
            let p = path(depth);
            let large = PageTableEntry(PRESENT | USER | LARGE_PAGE | (p.bait() & PHYS_MASK));
            p.f.set_entry(p.pdpt(), table_index(2, p.va), large);
            assert!(walk(&p).is_none(), "{depth:?}");
        }
    }

    // ── Leaf scan ─────────────────────────────────────────────────────────────

    /// A user space at a depth, built on host frames: the path from the root
    /// to one PD over the 1 GiB-aligned `base`, whose entry 0 and entry 2 name
    /// PTs, whose entry 1 is a user large leaf, and whose entry 3 is a
    /// supervisor large leaf over the bait, every entry of which is a present
    /// user "leaf", so a scan that read a large leaf's frame as a table would
    /// report them. `leaves` lists each leaf in VA order, the user large
    /// leaf's 512 pages among them.
    struct Space
    {
        f: Frames,
        top: usize,
        base: u64,
        leaves: Vec<(u64, u64, u64)>,
    }

    impl Space
    {
        /// The end of the PD's span: every leaf lies below it.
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
            // through its `Frames` address (identity translation), and no
            // reference to any of them is live while the scan reads.
            let stop = unsafe { scan.table(self.f.addrs[0], self.top, start, self.hi()) };
            (got, stop.unwrap_or(self.hi()))
        }
    }

    /// The frame of the user large leaf of [`space`]: 2 MiB-aligned.
    const LARGE_BASE: u64 = 0x8000_0000;

    fn space(depth: PagingDepth) -> Space
    {
        let base = va_for(depth) & !((1 << 30) - 1);
        let top = depth.levels() - 1;
        let f = frames(top + 3);
        let (pd, pt_a, pt_b, bait) = (
            f.addrs[top - 1],
            f.addrs[top],
            f.addrs[top + 1],
            f.addrs[top + 2],
        );
        for (i, level) in (2..=top).rev().enumerate()
        {
            let child = PageTableEntry(PageTableEntry::new_table(f.addrs[i + 1]).0 | USER);
            f.set_entry(f.addrs[i], table_index(level, base), child);
        }
        let lure = PageTableEntry(PRESENT | USER | WRITABLE | (bait & PHYS_MASK));
        for index in 0..512
        {
            f.set_entry(bait, index, lure);
        }
        let table = |pt| PageTableEntry(PageTableEntry::new_table(pt).0 | USER);
        f.set_entry(pd, 0, table(pt_a));
        let large = PRESENT | USER | NO_EXECUTE | ACCESSED | LARGE_PAGE | LARGE_BASE;
        f.set_entry(pd, 1, PageTableEntry(large));
        f.set_entry(pd, 2, table(pt_b));
        f.set_entry(
            pd,
            3,
            PageTableEntry(PRESENT | LARGE_PAGE | (bait & PHYS_MASK)),
        );
        let mut leaves = Vec::new();
        for (pt, pd_index, slot, writable) in [
            (pt_a, 0u64, 0usize, true),
            (pt_a, 0, 1, true),
            (pt_a, 0, 2, false),
            (pt_a, 0, 511, false),
            (pt_b, 2, 0, true),
            (pt_b, 2, 5, false),
        ]
        {
            let va = base + (pd_index << 21) + ((slot as u64) << 12);
            let frame = 0x4000_0000 + ((slot as u64) << 12) + (pd_index << 24);
            let bits = PRESENT | USER | frame | if writable { WRITABLE } else { NO_EXECUTE };
            f.set_entry(pt, slot, PageTableEntry(bits));
            leaves.push((va, frame, bits));
            if pd_index == 0 && slot == 511
            {
                for page in 0..512u64
                {
                    let frame = LARGE_BASE + (page << 12);
                    let bits = (large & !LARGE_PAGE & !PHYS_MASK) | frame;
                    leaves.push((base + (1 << 21) + (page << 12), frame, bits));
                }
            }
        }
        Space {
            f,
            top,
            base,
            leaves,
        }
    }

    // The defects caught: a scan that misses a leaf, reports one out of VA
    // order or with another frame or bits, reads the PML5 index wrongly at
    // five levels, or reads a large leaf's frame as a table.
    #[test]
    fn a_leaf_scan_reports_every_present_leaf_in_va_order()
    {
        for depth in DEPTHS
        {
            let s = space(depth);
            let (got, stop) = s.scan(s.base, usize::MAX, None);
            assert_eq!(got, s.leaves, "{depth:?}");
            assert_eq!(stop, s.hi(), "{depth:?}");
            let (got, _) = s.scan(s.leaves[2].0, usize::MAX, None);
            assert_eq!(got, s.leaves[2..], "{depth:?}: a scan from a leaf's VA");
        }
    }

    // The defects caught: a budget that is not honoured, a resume VA that
    // skips a leaf or repeats one, or a resumed scan that makes no progress.
    #[test]
    fn a_budgeted_leaf_scan_resumes_where_it_stopped()
    {
        for depth in DEPTHS
        {
            let s = space(depth);
            for budget in [s.top + 1, s.top + 2, s.top + 5, 64, 600]
            {
                let mut all = Vec::new();
                let mut start = s.base;
                while start < s.hi()
                {
                    let (got, stop) = s.scan(start, budget, None);
                    assert!(
                        stop > start,
                        "{depth:?} budget {budget}: no progress at {start:#x}"
                    );
                    all.extend(got);
                    start = stop;
                }
                assert_eq!(all, s.leaves, "{depth:?} budget {budget}");
            }
        }
    }

    // The defect caught: a refused leaf that is skipped instead of reported as
    // the place to resume, a page of a large leaf included, and a scan resumed
    // inside a large leaf's window that does not start at the page it names.
    #[test]
    fn a_refused_leaf_stops_the_scan_at_its_va()
    {
        for depth in DEPTHS
        {
            let s = space(depth);
            for refused in [4, 100, 515, 517]
            {
                let (got, stop) = s.scan(s.base, usize::MAX, Some(s.leaves[refused].0));
                assert_eq!(got, s.leaves[..refused], "{depth:?} {refused}");
                assert_eq!(stop, s.leaves[refused].0, "{depth:?} {refused}");
                let (rest, _) = s.scan(stop, usize::MAX, None);
                assert_eq!(rest, s.leaves[refused..], "{depth:?} {refused}");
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
        for depth in DEPTHS
        {
            let s = space(depth);
            let window = s.base + (1 << 21);
            // leaves[4] is the large leaf's first page, after pt_a's four.
            assert_eq!(s.leaves[4].0, window, "{depth:?}");
            for pages in [1usize, 2, 17, 511]
            {
                // One entry at each level from the root to the large leaf's.
                let (got, stop) = s.scan(window, s.top + pages, None);
                assert_eq!(got, s.leaves[4..4 + pages], "{depth:?} {pages}");
                assert_eq!(stop, window + ((pages as u64) << 12), "{depth:?} {pages}");
            }
        }
    }

    // ── Level descent ─────────────────────────────────────────────────────────

    /// An `ensure` for `descend_alloc` that hands out `addrs` in order, one per
    /// absent entry it is handed, linking each into that entry; `handed`
    /// counts the frames handed out.
    fn hand_out<'a>(
        addrs: &'a [u64],
        handed: &'a mut usize,
    ) -> impl FnMut(&mut PageTableEntry) -> Result<u64, PagingError> + 'a
    {
        move |e: &mut PageTableEntry| {
            if !e.is_present()
            {
                *e = PageTableEntry::new_table(addrs[*handed]);
                *handed += 1;
            }
            Ok(e.phys_addr())
        }
    }

    /// Build the path from a root at `depth` (`f.addrs[0]`) to the PD for `va`
    /// out of `f.addrs[1..top]`, returning the PD's address.
    fn link_to_pd(f: &Frames, depth: PagingDepth, va: u64) -> u64
    {
        let top = depth.levels() - 1;
        let mut handed = 0;
        // SAFETY: every address names a live, zeroed host frame with write
        // provenance (`Frames`), and the identity addresses are their VAs.
        let pd = unsafe {
            descend_alloc(
                f.addrs[0],
                va,
                top,
                1,
                hand_out(&f.addrs[1..top], &mut handed),
            )
        };
        pd.map(|t| addr_of(t)).unwrap()
    }

    #[test]
    fn descend_alloc_builds_one_table_per_level_below_the_root_at_either_depth()
    {
        for depth in DEPTHS
        {
            let top = depth.levels() - 1;
            let va = va_for(depth);
            // The root plus one table per level below it, and one spare, so a
            // descent that took one table too many is counted.
            let f = frames(top + 2);
            let children = &f.addrs[1..];
            let mut handed = 0;
            let mut ensure = hand_out(children, &mut handed);
            // SAFETY: as in `link_to_pd`.
            let pt =
                unsafe { descend_alloc(f.addrs[0], va, top, 0, &mut ensure) }.map(|t| addr_of(t));
            // SAFETY: as above; the second descent walks the tables the first built.
            let again =
                unsafe { descend_alloc(f.addrs[0], va, top, 0, &mut ensure) }.map(|t| addr_of(t));
            drop(ensure);
            // One table per level below the root, all by the first descent:
            // the PT is the last of them, and the second descent built none.
            assert_eq!(handed, top, "{depth:?}");
            assert_eq!(pt, Ok(children[top - 1]), "{depth:?}");
            assert_eq!(again, pt, "{depth:?}");
            // SAFETY: the root is a live host frame with write provenance;
            // `read_entry` forms no reference.
            let root_entry = unsafe { read_entry(f.addrs[0], table_index(top, va)) };
            assert_eq!(root_entry.phys_addr(), children[0], "{depth:?}");
        }
    }

    #[test]
    fn descend_alloc_propagates_an_allocation_failure()
    {
        let f = frames(1);
        let mut calls = 0;
        // SAFETY: the root is a live host frame with write provenance; `ensure`
        // fails before any child is named.
        let result = unsafe {
            descend_alloc(f.addrs[0], va_for(PagingDepth::Five), 4, 0, |_| {
                calls += 1;
                Err(PagingError::NotGranted)
            })
        };
        assert_eq!(result.err(), Some(PagingError::NotGranted));
        assert_eq!(calls, 1);
    }

    #[test]
    fn descend_existing_reaches_the_pd_and_stops_at_an_absent_entry()
    {
        for depth in DEPTHS
        {
            let top = depth.levels() - 1;
            let va = va_for(depth);
            let f = frames(top);
            let pd = link_to_pd(&f, depth, va);
            // SAFETY: the path is built of live host frames with write
            // provenance, reached through the identity translation.
            let reached = unsafe { descend_existing(f.addrs[0], va, top, 1, |pa| pa) };
            assert_eq!(reached.map(|t| addr_of(t)), Some(pd), "{depth:?}");

            // The PD entry is absent: no PT to reach.
            // SAFETY: as above.
            let pt = unsafe { descend_existing(f.addrs[0], va, top, 0, |pa| pa) };
            assert!(pt.is_none(), "{depth:?}");

            // A VA whose root entry is absent leaves the path at the root.
            let other = va ^ (1 << (12 + 9 * top));
            // SAFETY: as above.
            let off_path = unsafe { descend_existing(f.addrs[0], other, top, 1, |pa| pa) };
            assert!(off_path.is_none(), "{depth:?}");
        }
    }

    #[test]
    fn descend_existing_never_descends_a_large_pd_leaf()
    {
        // A descent that read the leaf's frame as a PT would return that frame.
        for depth in DEPTHS
        {
            let top = depth.levels() - 1;
            let va = va_for(depth);
            let f = frames(top + 1);
            let pd = link_to_pd(&f, depth, va);
            let data = f.addrs[top];
            let large = PageTableEntry(PRESENT | USER | LARGE_PAGE | (data & PHYS_MASK));
            f.set_entry(pd, table_index(1, va), large);
            // SAFETY: as in the test above.
            let pt = unsafe { descend_existing(f.addrs[0], va, top, 0, |pa| pa) };
            assert!(pt.is_none(), "{depth:?}");
        }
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

    /// Raw leaf PTE bits: present user page on `frame` with `rights`.
    fn leaf(frame: u64, rights: Rights) -> u64
    {
        let pte = PRESENT | USER | (frame & PHYS_MASK);
        match rights
        {
            Rights::ReadOnly => pte | NO_EXECUTE,
            Rights::Writable => pte | WRITABLE | NO_EXECUTE,
            Rights::Executable => pte,
        }
    }

    #[test]
    fn classify_fresh_when_prior_absent()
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
        let prior = leaf(FRAME_A, Rights::ReadOnly); // R-- (NX)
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
        let new = leaf(FRAME_A, Rights::ReadOnly); // R-- (NX)
        assert_eq!(classify_user_map(prior, new), MapOutcome::Replace);
    }

    #[test]
    fn classify_replace_when_frame_changes()
    {
        // Same rights but a different frame is a dangerous stale entry.
        let prior = leaf(FRAME_A, Rights::Writable);
        let new = leaf(FRAME_B, Rights::Writable);
        assert_eq!(classify_user_map(prior, new), MapOutcome::Replace);
    }

    // ── Large leaves ──────────────────────────────────────────────────────────

    /// A 2 MiB-aligned frame for the windows below.
    const WINDOW_BASE: u64 = 0x1_4000_0000;
    /// A writable data leaf's bits outside the frame, as `new_user_leaf` makes
    /// them (A pre-set), with both grant bits.
    const DATA: u64 = PRESENT | USER | WRITABLE | NO_EXECUTE | ACCESSED | GRANT_WRITE;

    /// The 512 leaf words of a window mapping `base` onward with `attrs`.
    fn window(base: u64, attrs: u64) -> Vec<u64>
    {
        (0..512u64).map(|i| attrs | (base + (i << 12))).collect()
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

    /// Clear `bits` in every word of `w`.
    fn clear_all(w: &mut [u64], bits: u64)
    {
        for e in w
        {
            *e &= !bits;
        }
    }

    fn promote(words: &[u64]) -> Option<u64>
    {
        large_leaf_of(|i| words[i])
    }

    // The defects caught: a leaf that drops a bit of the window's leaves, sets
    // the wrong frame or no PS, or loses a D set in one leaf only.
    #[test]
    fn a_uniform_window_is_one_large_leaf_holding_every_leafs_a_and_d()
    {
        let mut words = window(WINDOW_BASE, DATA);
        assert_eq!(promote(&words), Some(DATA | LARGE_PAGE | WINDOW_BASE));
        words[300] |= DIRTY;
        words[0] &= !ACCESSED;
        assert_eq!(
            promote(&words),
            Some(DATA | DIRTY | LARGE_PAGE | WINDOW_BASE)
        );
    }

    // The defect caught: a read-only large leaf with D set, the shadow-stack
    // encoding under CET, from a D the window's leaves could not have had
    // set by an access but that a stray bit put there.
    #[test]
    fn a_read_only_large_leaf_never_takes_d()
    {
        let ro = DATA & !WRITABLE;
        let mut words = window(WINDOW_BASE, ro);
        words[7] |= DIRTY;
        assert_eq!(promote(&words), Some(ro | LARGE_PAGE | WINDOW_BASE));
        let words = window(WINDOW_BASE, ro | DIRTY);
        assert_eq!(promote(&words), Some(ro | LARGE_PAGE | WINDOW_BASE));
    }

    // The defects caught: a promotion of a window that is not one translation
    // of write-back, non-executable user memory at an aligned run.
    #[test]
    fn a_window_that_is_not_one_translation_is_not_promoted()
    {
        let cases: [(&str, Spoil); 10] = [
            ("a hole", |w| w[17] = 0),
            ("the first page absent", |w| w[0] = 0),
            ("a gap in the frames", |w| w[300] += 4096),
            ("frames out of order", |w| w.swap(2, 3)),
            ("a differing right", |w| w[5] &= !WRITABLE),
            ("a differing grant", |w| w[511] &= !GRANT_WRITE),
            ("executable", |w| clear_all(w, NO_EXECUTE)),
            ("PCD", |w| set_all(w, PCD)),
            ("PWT", |w| set_all(w, PWT)),
            ("the 4 KiB PAT bit", |w| set_all(w, LARGE_PAGE)),
        ];
        for (what, spoil) in cases
        {
            let mut words = window(WINDOW_BASE, DATA);
            spoil(&mut words);
            assert_eq!(promote(&words), None, "{what}");
        }
        let words = window(WINDOW_BASE + 4096, DATA);
        assert_eq!(promote(&words), None, "a base off 2 MiB alignment");
        let words = window(WINDOW_BASE, DATA & !USER);
        assert_eq!(promote(&words), None, "a supervisor window");
    }

    // The defects caught: a demotion that gives a page another frame or other
    // bits than the large leaf maps it with, or one whose leaves do not
    // promote back to the same large leaf.
    #[test]
    fn a_large_leaf_and_its_4k_leaves_round_trip()
    {
        let leaf = DATA | DIRTY | LARGE_PAGE | WINDOW_BASE;
        let members: Vec<u64> = (0..512u64)
            .map(|i| large_leaf_member(leaf, i << 12))
            .collect();
        for (i, &m) in (0u64..).zip(&members)
        {
            assert_eq!(m, DATA | DIRTY | (WINDOW_BASE + (i << 12)), "page {i}");
            assert_eq!(
                large_leaf_frame(leaf, 0x7f00_0020_0000 + (i << 12) + 0x123),
                m & PHYS_MASK
            );
        }
        assert_eq!(promote(&members), Some(leaf));
        assert!(is_user_large_leaf(PageTableEntry(leaf)));
        assert!(!is_user_large_leaf(PageTableEntry(leaf & !USER)));
        assert!(!is_user_large_leaf(PageTableEntry(leaf & !PRESENT)));
        assert!(!is_user_large_leaf(PageTableEntry(members[0])));
    }
}
