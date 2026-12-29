// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/paging.rs

//! x86-64 page-table entries, activation and invalidation at the boot paging
//! depth: four levels (PML4 → PDPT → PD → PT) or, under `CR4.LA57`, five (a PML5
//! above them). `crate::mm::page_table` walks and edits the tables through
//! [`Entries`].
//!
//! The bootloader negotiates the depth and hands the kernel a running
//! translation regime; [`init_paging_mode`] recovers it from `CR4.LA57` at
//! entry, as the riscv64 layer recovers its mode from `satp`, and every walk
//! starts at the root level that depth implies, so one kernel binary
//! supports both depths.
//!
//! # Index layout (level n reads VA bits \[20 + 9n : 12 + 9n\])
//! - Level 4: bits \[56:48\] → PML5 index (512 entries × 256 TiB each; 5-level only)
//! - Level 3: bits \[47:39\] → PML4 index (512 entries × 512 GiB each)
//! - Level 2: bits \[38:30\] → PDPT index (512 entries × 1 GiB each)
//! - Level 1: bits \[29:21\] → PD index   (512 entries × 2 MiB each)
//! - Level 0: bits \[20:12\] → PT index   (512 entries × 4 KiB each)

use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

pub use boot_protocol::x86_paging::{PagingDepth, next_level_boundary, table_index};

use crate::mm::page_table::{Directory, EntryFormat, Root, find_table};
use crate::mm::paging::{
    CacheMode, LARGE_PAGE_SIZE, LeafGrant, PageFlags, PagingError, UserAccess,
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
/// clears it.
const ACCESSED: u64 = 1 << 5;
/// Dirty — set by the processor on a write through a leaf; with R/W clear it
/// marks a shadow-stack page while `CR4.CET` is set.
const DIRTY: u64 = 1 << 6;
/// Page Size (PS) — set in a PDE/PDPTE to make it a large-page leaf.
const LARGE_PAGE: u64 = 1 << 7;
/// No-Execute — blocks instruction fetch; requires `IA32_EFER.NXE` = 1.
const NO_EXECUTE: u64 = 1 << 63;
/// Software bit (AVL, ignored by hardware in every entry type) that
/// marks a table-pointer entry whose table frame came from the address space's
/// own page-table pool ([`EntryFormat::POOLED`]). No leaf sets it. See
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
}

// ── Entry format ──────────────────────────────────────────────────────────────

/// The x86-64 entry format (core/kernel/docs/arch-interface.md § `paging`).
/// The kernel sets no global bit, and x86-64 has no hint that groups 4 KiB
/// leaves, so every page is a group of its own.
pub struct Entries;

impl EntryFormat for Entries
{
    const ACCESSED: u64 = ACCESSED;
    const OWN: u64 = LEAF_OWN;
    const POOLED: u64 = POOLED_TABLE;

    #[inline]
    fn root_level() -> usize
    {
        paging_depth().levels().saturating_sub(1)
    }

    fn user_half_end() -> u64
    {
        USER_CANONICAL_LIMIT.load(Ordering::Relaxed)
    }

    #[inline]
    fn is_present(word: u64) -> bool
    {
        word & PRESENT != 0
    }

    // PS makes a PD or PDPT entry a leaf; above those levels it is reserved.
    #[inline]
    fn directory(word: u64, level: usize) -> Directory
    {
        if word & PRESENT == 0
        {
            Directory::Absent
        }
        else if level > 2 || word & LARGE_PAGE == 0
        {
            Directory::Table(word & PHYS_MASK)
        }
        else
        {
            Directory::Leaf
        }
    }

    #[inline]
    fn phys(word: u64) -> u64
    {
        word & PHYS_MASK
    }

    fn table(phys: u64) -> u64
    {
        PageTableEntry::new_table(phys).0
    }

    // The processor takes U/S from every level, so a user table's entries all
    // carry it.
    fn user_table(phys: u64) -> u64
    {
        Self::table(phys) | USER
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
        let mut word = PageTableEntry::new_page(phys, flags).0 | USER;
        if grant.writable
        {
            word |= GRANT_WRITE;
        }
        if grant.executable
        {
            word |= GRANT_EXECUTE;
        }
        word
    }

    #[inline]
    fn protected(prior: u64, flags: PageFlags) -> Result<u64, PagingError>
    {
        protected_leaf(prior, flags)
    }

    // Every present user page is readable, so only W and X can narrow.
    #[inline]
    fn allows_all_of(new: u64, prior: u64) -> bool
    {
        let w_ok = prior & WRITABLE == 0 || new & WRITABLE != 0;
        let x_ok = prior & NO_EXECUTE != 0 || new & NO_EXECUTE == 0;
        w_ok && x_ok
    }

    // A present, never executable, write-back user leaf. Bit 7 is PS in a PD
    // entry and PAT in a PT entry; the kernel sets no PAT, and one that is set
    // rules the window out.
    fn window_attrs(first: u64) -> Option<u64>
    {
        const DECIDING: u64 = PRESENT | USER | NO_EXECUTE | PWT | PCD | LARGE_PAGE;
        (first & DECIDING == PRESENT | USER | NO_EXECUTE).then_some(first & !PHYS_MASK & !LEAF_OWN)
    }

    #[inline]
    fn maps_alike(word: u64, attrs: u64, phys: u64) -> bool
    {
        word & !PHYS_MASK & !LEAF_OWN == attrs && word & PHYS_MASK == phys
    }

    fn large_leaf(attrs: u64, phys: u64) -> u64
    {
        attrs | LARGE_PAGE | phys
    }

    // D on a leaf that is not writable is the shadow-stack encoding, so such a
    // leaf takes A alone.
    #[inline]
    fn own_bits(leaf: u64, bits: u64) -> u64
    {
        if leaf & WRITABLE != 0
        {
            bits & LEAF_OWN
        }
        else
        {
            bits & ACCESSED
        }
    }

    #[inline]
    fn is_user_large_leaf(word: u64) -> bool
    {
        word & (PRESENT | LARGE_PAGE | USER) == PRESENT | LARGE_PAGE | USER
    }

    #[inline]
    fn large_leaf_frame(leaf: u64, va: u64) -> u64
    {
        const IN_WINDOW: u64 = LARGE_PAGE_SIZE - 1;
        (leaf & PHYS_MASK & !IN_WINDOW) | (va & IN_WINDOW & PHYS_MASK)
    }

    #[inline]
    fn large_leaf_member(leaf: u64, va: u64) -> u64
    {
        (leaf & !PHYS_MASK & !LARGE_PAGE) | Self::large_leaf_frame(leaf, va)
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

// The host tests' machine stands in for it.
#[cfg(test)]
pub use crate::host::arch::write_satp_no_fence;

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

/// The [`LeafGrant`] a user leaf PTE records.
pub fn user_leaf_grant(pte: u64) -> LeafGrant
{
    LeafGrant {
        writable: pte & GRANT_WRITE != 0,
        executable: pte & GRANT_EXECUTE != 0,
    }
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
    let virt = pa; // identity: VA == PA

    // SAFETY: the kernel root installed in Phase 3 is never freed, and the
    // direct map reaches it.
    let root = unsafe { Root::at(phys_to_virt(root_pa)) };
    // SAFETY: as above, for the tables under it. Relaxed: only the boot CPU
    // edits this part of the tree.
    let table = unsafe { find_table(root, virt, 0, Ordering::Relaxed, phys_to_virt) };
    let Some(table) = table
    else
    {
        return;
    };
    table.slot(0, virt).store(0, Ordering::Relaxed);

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

/// Whether a ring-0 page fault at the kernel address `va`, its error code
/// `error_code`, is stale and resolves on retry after a local flush: an
/// ordinary write ([`write_fault_may_be_stale`]) to a page the kernel's tables
/// map with a writable 4 KiB leaf. That is a write through the read-only
/// translation a CPU kept of a shadow stack `mm::stack_guard::close` has since
/// made ordinary memory again. A 2 MiB leaf is never stale this way (no shadow
/// stack is one), so only a leaf table is consulted, and a `true` result needs
/// the live leaf to permit the write, so the retry makes progress.
///
/// # Safety
/// Must run at ring 0.
#[cfg(not(test))]
pub unsafe fn kernel_write_fault_is_spurious(va: u64, error_code: u64) -> bool
{
    // A racing edit at worst makes the entry read stale, and a wrong `true`
    // faults again on retry into the same check.
    write_fault_may_be_stale(va, error_code)
        && crate::mm::stack_guard::page_entry(va).is_some_and(kernel_leaf_permits_write)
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

/// The access a user leaf PTE (from `UserTables::translate`) grants, or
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
/// been changed by a context switch, with interrupts off.
#[cfg(not(test))]
pub unsafe fn user_fault_is_spurious(va: u64, access: UserAccess) -> bool
{
    fault_is_spurious_given(va, access, |va| {
        // SAFETY: the caller's contract.
        unsafe { translate_active(va) }.map(|(_pa, pte)| pte)
    })
}

/// The frame and the leaf of the user page `va` in the active tables, read
/// without their lock.
///
/// # Safety
/// Must run at ring 0 in the faulting thread's context, before CR3 changes and
/// with interrupts off: no table of the active tree is then freed during the
/// walk, since the free waits for this CPU's answer to its shootdown.
#[cfg(not(test))]
unsafe fn translate_active(va: u64) -> Option<(u64, u64)>
{
    use crate::mm::page_table::translate;
    use crate::mm::paging::phys_to_virt;

    // SAFETY: ring 0; reads CR3 to recover the active page-table root.
    let root = unsafe { read_root_phys() };
    // SAFETY: the active root is a live table, reached through the direct map.
    let root = unsafe { Root::at(phys_to_virt(root)) };
    // SAFETY: its tables stay live for the walk (the caller's contract).
    // Acquire: a table linked meanwhile is read after its entries.
    unsafe { translate(root, va, Ordering::Acquire, phys_to_virt) }
}

/// The `FAULT_ACCESS_PRESENT` bit a fault message carries for a fault at the
/// user address `va` that no `#PF` error code describes (a kernel copy's,
/// delivered by the syscall dispatcher): whether the live tables map `va`, as
/// the error code's P bit would report for the same access from user mode.
///
/// # Safety
/// Must run at ring 0 in the faulting thread's context, with its CR3 active and
/// interrupts off.
#[cfg(not(test))]
pub unsafe fn copy_fault_present(va: u64) -> bool
{
    if va >= user_va_top()
    {
        return false;
    }
    // SAFETY: the caller's contract.
    unsafe { translate_active(va) }.is_some()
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
    use crate::mm::page_table::{Table, large_leaf_of};

    // ── Direct-map split ──────────────────────────────────────────────────────

    // The defect caught: split entries with other flags than the large
    // direct-map leaf they replace (read-only, executable, uncacheable, or a
    // stray PS bit), which would change every direct-map access in the chunk.
    #[test]
    fn a_split_chunk_maps_its_pages_read_write_no_execute_write_back()
    {
        use crate::mm::direct_map::ram;

        let chunk = 0x4020_0000;
        let mut table = [0; 512];
        crate::mm::paging::fill_split_table(&mut table, chunk, ram);
        let table = table.map(PageTableEntry);
        for (i, e) in table.iter().enumerate()
        {
            assert_eq!(e.phys_addr(), chunk + (i as u64) * 4096);
            assert!(Entries::is_present(e.0) && e.0 & WRITABLE != 0 && e.0 & NO_EXECUTE != 0);
            assert_eq!(e.0 & (PCD | PWT | LARGE_PAGE), 0);
        }
    }

    // ── PTE construction ──────────────────────────────────────────────────────

    #[test]
    fn new_table_sets_present_and_writable()
    {
        let pte = PageTableEntry::new_table(0x1000);
        assert!(Entries::is_present(pte.0));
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
        assert!(Entries::is_present(pte.0));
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
        assert!(Entries::is_present(pte.0));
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
        assert!(Entries::is_present(pte.0));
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
        let ram = PageTableEntry(crate::mm::direct_map::ram(0x0012_3000));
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
        let names_table =
            |word, level| matches!(Entries::directory(word, level), Directory::Table(0x1000));
        for level in 1..=4
        {
            assert!(names_table(table.0, level), "level {level}");
        }
        // PS marks a 2 MiB (PD) or 1 GiB (PDPT) leaf; PML4 and PML5 entries
        // have no PS bit, so a set bit 7 there does not make a leaf.
        assert!(!names_table(large.0, 1));
        assert!(!names_table(large.0, 2));
        assert!(names_table(large.0, 3));
        assert!(names_table(large.0, 4));
        assert_eq!(Entries::directory(0, 3), Directory::Absent);
        assert_eq!(Entries::directory(large.0, 1), Directory::Leaf);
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
        let device = Entries::user_page(phys, device_flags, LeafGrant::of(device_flags));
        let protected = protected_leaf(device, read_only).unwrap();
        let flags = user_leaf_flags(protected).unwrap();
        assert!(flags.cache == CacheMode::Uncacheable && !flags.writable);
        assert_eq!(PageTableEntry(protected).phys_addr(), phys);

        let ram = Entries::user_page(phys, read_only, LeafGrant::default());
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
        let map_only = Entries::user_page(phys, read_only, LeafGrant::default());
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
        let writable = Entries::user_page(phys, read_only, write);
        assert_eq!(user_leaf_grant(writable), write);
        let widened = protected_leaf(writable, rights(true, false)).unwrap();
        assert!(user_leaf_flags(widened).unwrap().writable);
        assert_eq!(user_leaf_grant(widened), write);
        assert_eq!(
            protected_leaf(writable, rights(false, true)),
            Err(PagingError::NotGranted)
        );
        let narrowed = protected_leaf(widened, read_only).unwrap();
        assert_eq!(narrowed, writable);

        // An Execute-bearing one widens to execute only.
        let executable = Entries::user_page(phys, read_only, exec);
        assert!(
            user_leaf_flags(protected_leaf(executable, rights(false, true)).unwrap())
                .unwrap()
                .executable
        );
        assert_eq!(
            protected_leaf(executable, rights(true, false)),
            Err(PagingError::NotGranted)
        );

        // The grant bits change no hardware-read field of the leaf.
        let both = Entries::user_page(phys, rights(true, false), LeafGrant::of(rights(true, true)));
        let plain = Entries::user_page(phys, rights(true, false), LeafGrant::default());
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
        large_leaf_of(&Table::of(words))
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
            .map(|i| Entries::large_leaf_member(leaf, i << 12))
            .collect();
        for (i, &m) in (0u64..).zip(&members)
        {
            assert_eq!(m, DATA | DIRTY | (WINDOW_BASE + (i << 12)), "page {i}");
            assert_eq!(
                Entries::large_leaf_frame(leaf, 0x7f00_0020_0000 + (i << 12) + 0x123),
                m & PHYS_MASK
            );
        }
        assert_eq!(promote(&members), Some(leaf));
        assert!(Entries::is_user_large_leaf(leaf));
        assert!(!Entries::is_user_large_leaf(leaf & !USER));
        assert!(!Entries::is_user_large_leaf(leaf & !PRESENT));
        assert!(!Entries::is_user_large_leaf(members[0]));
    }
}
