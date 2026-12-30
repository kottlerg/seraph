// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/address_space.rs

//! User-mode address space management.
//!
//! An [`AddressSpace`] owns one root page table (the boot depth's PML4 or
//! PML5 on x86-64, the negotiated-mode root on RISC-V). Intermediate page table frames are
//! drawn on demand from the wrapper object's page pool on the pooled map
//! path, or from the kernel page-table pool (`mm::kernel_pt_pool`) on the
//! kernel-direct path.
//!
//! `INIT_STACK_PAGES` is defined in the `init-protocol` ABI crate and
//! re-exported here. Init's bootstrap virtual addresses (the `InitInfo` page and
//! stack top) are the kernel's per-boot choice via [`choose_init_layout`], not
//! ABI constants.
//!
//! ## Kernel mapping inheritance
//! `new_user_with_root` copies kernel root entries [256..512] (PML4 or PML5 entries
//! on x86-64, by boot depth) from the currently active page table root into the
//! new user root, so kernel memory is reachable from user address spaces without
//! per-process kernel mapping maintenance.
//!
//! On RISC-V the equivalent root entries are 256–511 of the negotiated
//! mode's root table — the kernel half starts at root entry 256 in every
//! mode.
//!
//! ## Concurrency
//!
//! Every change of the page tables goes through an
//! [`Edit`](crate::mm::page_table::Edit), over one page or one 2 MiB piece of a
//! span. It takes the per-address-space `pt_lock`, writes the entries, makes the
//! invalidation they owe and then releases the frames they let go; this module
//! gives it the lock and the invalidation ([`Edited`]). Which edits hold
//! `pt_lock` across the remote invalidation, and which owe none
//! ([`MapOutcome`](crate::mm::paging::MapOutcome)), is defined in
//! `core/kernel/docs/memory-internals.md` § Edits of an Address Space and § SMP
//! TLB Shootdown. The only lock that nests under `pt_lock` is the PT-frame
//! source: the wrapper's pool lock, or the kernel page-table pool lock for the
//! boot maps.
//!
//! A read of the tables holds `pt_lock` for the walk.
//!
//! Fresh/Widen safety rests on the spurious-fault retry (Widen) and on x86-64 not
//! caching not-present entries (Fresh) — not on the context-switch TLB flush — so
//! it holds unchanged under PCID/ASID tagging.
//!
//! `pt_lock` does NOT disable interrupts (shootdown needs them enabled).
//! `preempt_disable()` is held across the whole edit-then-shootdown sequence:
//! it satisfies the shootdown protocol's same-CPU invariant and ensures the
//! mapping is fully TLB-coherent before the operation returns.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};

use boot_protocol::{InitSegment, SegmentFlags};

use crate::cpu_mask::{AtomicCpuMask, MaskSource};
use crate::mm::PAGE_SIZE;
#[cfg(not(test))]
use crate::mm::UserSpan;
#[cfg(not(test))]
use crate::mm::kernel_pt_pool::KernelPtPool;
#[cfg(not(test))]
use crate::mm::page_table::{
    Cpus, Edit, Edited, Flush, PROMOTE_BATCH, Root, UserTables, WarmLargeLeaf,
};
use crate::mm::paging::phys_to_virt;
#[cfg(not(test))]
use crate::mm::user_span::{Caller, Target};
use syscall::SyscallError;

// Init stack page count is part of the init protocol ABI; the init VA layout
// (info page + stack top) is the kernel's per-boot choice, not an ABI constant.
pub use init_protocol::INIT_STACK_PAGES;
use process_layout::{INIT_INFO_WINDOW, INIT_STACK_GUARD_WINDOW, STACK_GUARD_PAGES};

// The IPC buffer page of init's first thread, at its protocol address, lies
// below every window the kernel places init's pages from.
const _: () = {
    let end = init_protocol::INIT_IPC_BUFFER_VA + PAGE_SIZE as u64;
    assert!(end <= INIT_INFO_WINDOW.base);
    assert!(end <= INIT_STACK_GUARD_WINDOW.base);
    assert!(end <= process_layout::IMAGE_WINDOW.base);
};

/// Degraded-fallback base of the read-only `InitInfo` region mapped into init,
/// used only when the entropy pool is unavailable at the layout draw. The
/// region spans up to `INIT_INFO_MAX_PAGES` contiguous pages from this address,
/// which end at the lowest of the fallback stack's guard pages. A fixed VA below
/// the 256 GiB Sv39 user top, so the fallback is valid on both architectures;
/// it bounds no count.
pub const DEFAULT_INIT_INFO_VA: u64 = DEFAULT_INIT_STACK_TOP
    - INIT_STACK_RESERVE
    - init_protocol::INIT_INFO_MAX_PAGES as u64 * PAGE_SIZE as u64;

/// Degraded-fallback top of init's user stack. `INIT_STACK_PAGES` pages map
/// immediately below, with `STACK_GUARD_PAGES` unmapped guard pages beneath
/// them. A fixed VA below the 256 GiB Sv39 user top, like
/// `DEFAULT_INIT_INFO_VA`.
pub const DEFAULT_INIT_STACK_TOP: u64 = 0x3F_FFFF_E000;

/// Bootstrap virtual addresses the kernel chooses for the init process.
///
/// The `InitInfo` page address is delivered to init in its entry register; the
/// stack top becomes init's initial stack pointer. Neither is an ABI constant,
/// so the kernel may vary them per-boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitLayout
{
    /// Base VA of the read-only `InitInfo` region.
    pub init_info_va: u64,
    /// Top of init's user stack.
    pub init_stack_top: u64,
}

/// Cached init layout for this boot. `init_info_va == 0` means not yet drawn
/// (a real `InitInfo` VA is never 0). Init is a singleton, and two Phase 9
/// readers use its layout — `kernel_entry` (the `InitInfo` and stack mappings
/// and init's entry argument) and the user trap-frame build in `sched::enter` —
/// so the random draw is made once and cached to keep both readers in agreement.
static INIT_LAYOUT_INFO_VA: AtomicU64 = AtomicU64::new(0);
static INIT_LAYOUT_STACK_TOP: AtomicU64 = AtomicU64::new(0);

/// Bytes from the lowest of init's stack guard pages to its stack top: the
/// `STACK_GUARD_PAGES` guard pages, as below every other placed userspace
/// stack (docs/build-system.md § Custom Targets gives the span they cover),
/// and the `INIT_STACK_PAGES` stack pages above them.
const INIT_STACK_RESERVE: u64 =
    (STACK_GUARD_PAGES as u64 + INIT_STACK_PAGES as u64) * PAGE_SIZE as u64;

// The highest guard's stack top stays below the layout ceiling, so the stack
// top `init_layout_from_entropy` derives never saturates.
const _: () = assert!(
    INIT_STACK_GUARD_WINDOW.end() <= process_layout::LAYOUT_VA_CEILING - INIT_STACK_RESERVE
);

/// Build init's layout from 16 bytes of entropy: the LE `u64` at `[0..8]`
/// draws the `InitInfo` base from `INIT_INFO_WINDOW`, the one at `[8..16]`
/// draws the lowest stack guard page from `INIT_STACK_GUARD_WINDOW`, and the
/// stack top sits `STACK_GUARD_PAGES` guard pages and `INIT_STACK_PAGES` mapped
/// pages above it (the guard pages stay unmapped below the stack base).
fn init_layout_from_entropy(entropy: [u8; 16]) -> InitLayout
{
    let mut word = [0u8; 8];
    word.copy_from_slice(&entropy[0..8]);
    let init_info_va = INIT_INFO_WINDOW.pick(u64::from_le_bytes(word));
    word.copy_from_slice(&entropy[8..16]);
    let guard = INIT_STACK_GUARD_WINDOW.pick(u64::from_le_bytes(word));
    InitLayout {
        init_info_va,
        init_stack_top: guard.saturating_add(INIT_STACK_RESERVE),
    }
}

/// Draw init's layout for this boot (ASLR, #39).
///
/// Requires the entropy pool (seeded in Phase 5, before the first caller in
/// Phase 9); if it is somehow unavailable the layout degrades to the
/// deterministic `DEFAULT_INIT_*` addresses with a console warning, matching
/// the entropy subsystem's graceful-degradation stance.
#[cfg(not(test))]
fn draw_init_layout() -> InitLayout
{
    if crate::entropy::is_seeded()
    {
        let mut entropy = [0u8; 16];
        crate::entropy::fill_bytes(&mut entropy);
        return init_layout_from_entropy(entropy);
    }
    crate::kprintln!(warn: "mm: init layout not randomized, reason=entropy-unseeded");
    InitLayout {
        init_info_va: DEFAULT_INIT_INFO_VA,
        init_stack_top: DEFAULT_INIT_STACK_TOP,
    }
}

/// Host-test stand-in: the real draw path needs the `cfg(not(test))` entropy
/// subsystem. A fixed pattern keeps the cache logic testable.
#[cfg(test)]
fn draw_init_layout() -> InitLayout
{
    init_layout_from_entropy([0xA5; 16])
}

/// Return the init process's bootstrap VA layout for this boot, drawing it on
/// the first call and returning the cached value thereafter.
///
/// The analogue of `process-layout`'s `choose_process_layout` for the
/// kernel→init handover. The drawing call must remain the Phase 9 boot-thread
/// call — the entropy draw is not interrupt-safe. Safe to call from the single
/// boot thread across boot phases; not intended for concurrent use.
#[must_use]
pub fn choose_init_layout() -> InitLayout
{
    let cached = INIT_LAYOUT_INFO_VA.load(Ordering::Relaxed);
    if cached != 0
    {
        return InitLayout {
            init_info_va: cached,
            init_stack_top: INIT_LAYOUT_STACK_TOP.load(Ordering::Relaxed),
        };
    }

    let layout = draw_init_layout();
    INIT_LAYOUT_STACK_TOP.store(layout.init_stack_top, Ordering::Relaxed);
    INIT_LAYOUT_INFO_VA.store(layout.init_info_va, Ordering::Relaxed);
    layout
}

// ── AddressSpace ──────────────────────────────────────────────────────────────

/// A user-mode virtual address space.
///
/// Owns the physical frame of the root page table. Intermediate frames
/// allocated during mapping are tracked implicitly through the page table
/// structure; their source and reclaim (pool-drawn nodes return to the per-AS
/// pool via [`Edit::unmap_span`](crate::mm::page_table::Edit::unmap_span) and with the
/// donations at destruction, kernel-pool nodes are never returned) are
/// defined in `core/kernel/docs/memory-internals.md` § Page Table Node Ownership.
pub struct AddressSpace
{
    /// Physical address of the root page table frame (PML4 or PML5 / RISC-V root).
    pub root_phys: u64,
    /// Virtual address of the root frame (via the direct physical map).
    pub root_virt: u64,
    /// Set of CPUs currently running threads in this address space.
    ///
    /// CPU N present = CPU N has this AS active, TLB may contain cached entries.
    /// Updated on every context switch by the scheduler; queried by TLB
    /// shootdown to determine which CPUs need IPIs. A view over the words
    /// right after this struct in its wrapper page
    /// ([`attach_active_cpus`](Self::attach_active_cpus)).
    active_cpus: AtomicCpuMask,
    /// Lock serializing page table modifications (map/unmap/protect).
    ///
    /// Simple CAS spin lock — does NOT disable interrupts (shootdown needs
    /// IF=1 to deliver IPIs). Preemption is prevented by caller's
    /// `preempt_disable()`.
    pt_lock: AtomicBool,
    /// Edits that have released `pt_lock` with the invalidation of their changes
    /// still to come: raised under `pt_lock`, lowered with no lock once the
    /// invalidation is complete, and read under `pt_lock` by an edit that changed
    /// nothing
    /// (core/kernel/docs/memory-internals.md § Edits of an Address Space).
    /// Preemption is disabled in between, so it is at most the CPUs online.
    deferring: AtomicU32,
    /// Hardware address-space tag (x86-64 PCID / RISC-V ASID), or `0` when
    /// untagged (unclaimed, or the full-flush fallback when tagging is
    /// unavailable). Claimed lazily on first `activate` from
    /// [`crate::mm::tag_allocator`]. Written only under the tag-pool lock
    /// (by the owner's own claim or by eviction); read lock-free by `activate`
    /// (a 0 sends it to the locked claim) and by [`Edited::invalidate`] (a revoked
    /// tag is harmless: core/kernel/docs/memory-internals.md § SMP TLB
    /// Shootdown). The teardown's `tag_allocator::free_tag` reads it under the
    /// lock, so an eviction cannot hand the dying space's tag to another space
    /// between the read and the free (see the `tag_allocator` § Concurrency).
    /// `u16` holds every hardware tag: x86-64 PCIDs are 12 bits and RISC-V
    /// ASIDs at most 16 (`satp.ASID`).
    pub(crate) tag: AtomicU16,
    /// The global allocator generation stamped when this space claimed its
    /// current `tag`. Globally unique per claim; distinguishes this space's
    /// claim on a tag from any later space that reuses the same tag value, so a
    /// per-CPU generation check flushes a tag before its first use under a new
    /// owner. A `u64` cannot wrap: at one claim per nanosecond it lasts over 500
    /// years.
    pub(crate) tag_gen: AtomicU64,
    /// Bumped (when tagging is enabled) on every Replace-class modification
    /// (unmap, remap to a different frame, permission narrow).
    /// A CPU switched away from this space compares its last-synced value
    /// against this on reactivation and flushes the tag if it lags, catching
    /// unmaps it missed while it was elsewhere.
    /// A `u64` cannot wrap: at one modification per nanosecond it lasts over 500
    /// years.
    pub(crate) tlb_gen: AtomicU64,
    /// Observers to notify at this address space's terminal end, the first
    /// terminal fault or `SYS_ASPACE_EXIT` of any of its threads: a chain of
    /// death-observer nodes, each drawn from the
    /// observing queue's pool at bind and carrying its caller-chosen
    /// `correlator` (mirroring `ThreadControlBlock::death_observers`).
    /// Semantics are defined in `docs/capability-model.md` § "Kill process"
    /// pattern and `core/kernel/docs/syscalls.md` §
    /// `SYS_CAP_BIND_DEATH`. Owned by `death_lock`.
    death_observers: crate::sched::thread::DeathObserverChain,
    /// Serialises `death_observers` and the retained
    /// terminal-end state below against a concurrent bind
    /// ([`Self::bind_or_retained`]) and the terminal-end record
    /// (`record_aspace_end`) — the address-space analogue of a
    /// thread's `sched_lock` role for `ThreadControlBlock::death_observers`.
    /// Those three fields are bare under the exception of
    /// docs/coding-standards.md § Concurrency, with this lock as their owner
    /// (core/kernel/docs/memory-internals.md § Address Space Objects).
    death_lock: crate::sync::Spinlock,
    /// Set at this address space's terminal end: the first terminal fault or
    /// `SYS_ASPACE_EXIT` of any of its threads. A later bind onto an ended
    /// space delivers `end_reason` to the new observer instead of dropping the
    /// event — the address-space analogue of retaining a thread's
    /// `exit_reason` past death. First end wins: a later fault or exit neither
    /// overwrites the reason nor posts the observers again. Owned by
    /// `death_lock`.
    ended: bool,
    /// This space's address-space hold state, a
    /// [`HoldState`](crate::sched::hold::HoldState) byte: moved from `Free` to
    /// `Holding` by `SYS_ASPACE_HOLD` and from `Held` to `Releasing` by
    /// `SYS_ASPACE_RELEASE` with compare-exchanges, so one hold and one release
    /// run at a time, and read by the start commit under the started thread's
    /// `sched_lock`, which defers a start while the space is held
    /// (core/kernel/docs/thread-lifecycle-and-sleep.md § Address-Space Hold).
    hold: AtomicU8,
    /// Retained terminal-end reason, valid when `ended`: `EXIT_FAULT_BASE +
    /// vector` or `EXIT_RUN_LIMIT` for a fault, the encoded exit code (`0` for a clean exit) for
    /// an exit. Owned by `death_lock`.
    end_reason: u64,
}

// SAFETY: All mutable state is protected by pt_lock (page tables), death_lock
// (death observers + retained terminal-end state), or atomic operations
// (active_cpus, hold). Safe to share across threads and CPUs.
unsafe impl Send for AddressSpace {}
// SAFETY: pt_lock serializes page table modifications; death_lock serializes the
// death-observer set; active_cpus is atomic.
unsafe impl Sync for AddressSpace {}

/// Whether a `SYS_THREAD_WRITE_MEM` may write a page the thread's leaf makes
/// read-only, such as its text: the call's `THREAD_MEM_TEXT` flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextWrite
{
    /// `THREAD_MEM_TEXT` set: a read-only page whose leaf grants write or
    /// execute and whose frame is mapped once and not marked as shared text
    /// takes the write.
    Permitted,
    /// `THREAD_MEM_TEXT` clear: a read-only page refuses the write.
    Refused,
}

/// The direction and buffer of an [`AddressSpace::copy_user_bytes`].
pub enum UserCopy<'a>
{
    /// Read the range into the buffer.
    Read(&'a mut [u8]),
    /// Write the buffer into the range.
    Write
    {
        /// The bytes to write.
        src: &'a [u8],
        /// Whether a read-only page may be written.
        text: TextWrite,
    },
}

/// The direction and kernel buffer of an
/// [`AddressSpace::copy_caller_memory`].
pub enum CallerCopy<'a>
{
    /// Read the caller's memory into the buffer.
    From(&'a mut [u8]),
    /// Write the buffer into the caller's memory.
    To(&'a [u8]),
}

/// One page's share of a byte range: the page's base VA, the byte offset in
/// the page, the offset in the caller's buffer, and the byte count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageSpan
{
    /// Page-aligned VA of the page.
    pub page: u64,
    /// Offset of the first byte in the page.
    pub in_page: usize,
    /// Offset of the first byte in the buffer.
    pub offset: usize,
    /// Bytes in this page.
    pub len: usize,
}

/// The pages `[va, va + len)` covers, in order, each with its share of the
/// range. The caller has checked that the range does not wrap; one that would
/// is cut at the end of the address space.
pub fn page_spans(va: u64, len: usize) -> impl Iterator<Item = PageSpan>
{
    const OFFSET_MASK: u64 = PAGE_SIZE as u64 - 1;
    let mut cursor = va;
    let end = va.saturating_add(len as u64);
    core::iter::from_fn(move || {
        if cursor >= end
        {
            return None;
        }
        let base = cursor & !OFFSET_MASK;
        // A saturated page end is past `end`, so the minimum is `end`.
        let next = base.saturating_add(PAGE_SIZE as u64).min(end);
        #[expect(
            clippy::cast_possible_truncation,
            reason = "each value is below PAGE_SIZE or len. `va <= cursor < next`, so neither \
                      difference wraps"
        )]
        let span = PageSpan {
            page: base,
            in_page: (cursor & OFFSET_MASK) as usize,
            offset: cursor.wrapping_sub(va) as usize,
            len: next.wrapping_sub(cursor) as usize,
        };
        cursor = next;
        Some(span)
    })
}

/// The addresses of the `page_count` pages from page-aligned `base`, in order;
/// `None` when the span passes the end of the address space.
fn span_pages(base: u64, page_count: usize) -> Option<core::iter::StepBy<core::ops::Range<u64>>>
{
    let end = (page_count as u64)
        .checked_mul(PAGE_SIZE as u64)
        .and_then(|bytes| base.checked_add(bytes))?;
    Some((base..end).step_by(PAGE_SIZE))
}

/// Bytes of the pieces a region walk cuts its span into
/// ([`region_pieces`]): one leaf table's span, 512 pages, and one large leaf.
const REGION_PIECE_BYTES: u64 = 2 * 1024 * 1024;

/// The pieces `[base, + page_count pages)` is walked in by the mapping
/// syscalls (`syscall::long_call::in_pieces`) and
/// `AddressSpace::unmap_region_if_phys`:
/// each piece's first page and page count, in order, every boundary between
/// two on a [`REGION_PIECE_BYTES`] boundary, so that a piece covers at most
/// one leaf table's leaves, and a large leaf lies in one piece unless an end
/// of the span cuts it. None for an empty span, or one that passes the end of
/// the address space. `base` is page-aligned.
pub(crate) fn region_pieces(base: u64, page_count: usize) -> impl Iterator<Item = (u64, usize)>
{
    let end = u64::try_from(page_count)
        .ok()
        .and_then(|pages| pages.checked_mul(PAGE_SIZE as u64))
        .and_then(|bytes| base.checked_add(bytes))
        .unwrap_or(base);
    let mut cursor = base;
    core::iter::from_fn(move || {
        if cursor >= end
        {
            return None;
        }
        // The next piece boundary above the cursor, or the span's end; the
        // end does not wrap, so the boundary below it does not either.
        let next = (cursor | (REGION_PIECE_BYTES - 1))
            .checked_add(1)
            .map_or(end, |boundary| boundary.min(end));
        let pages = next
            .wrapping_sub(cursor)
            .checked_div(PAGE_SIZE as u64)
            .and_then(|pages| usize::try_from(pages).ok())?;
        let piece = (cursor, pages);
        cursor = next;
        Some(piece)
    })
}

/// Whether `[base, end)`, a non-empty page-aligned span, lies in one piece
/// ([`region_pieces`]), which a mapping syscall then does with no piece walk.
/// An empty span, which only a path past a mispredicted check holds, may be
/// reported as one piece, whose walk then covers no page.
#[expect(
    clippy::inline_always,
    reason = "each mapping syscall asks once; out of line, a one-page call pays a call for an \
              exclusive-or and a compare"
)]
#[inline(always)]
pub(crate) fn in_one_piece(base: u64, end: u64) -> bool
{
    // The span's last byte lies in base's piece exactly when the two addresses
    // agree above the piece's bits.
    (base ^ end.wrapping_sub(1)) < REGION_PIECE_BYTES
}

/// The page count of the first piece of `[base, + page_count pages)`
/// ([`region_pieces`]), at most `page_count`. `base` is page-aligned.
pub(crate) fn first_piece_pages(base: u64, page_count: usize) -> usize
{
    // The bytes from base to the next piece boundary: at most one piece, so
    // the subtraction does not wrap.
    let to_boundary = REGION_PIECE_BYTES.wrapping_sub(base & (REGION_PIECE_BYTES - 1));
    to_boundary
        .checked_div(PAGE_SIZE as u64)
        .and_then(|pages| usize::try_from(pages).ok())
        .map_or(page_count, |pages| pages.min(page_count))
}

/// The byte of a `SYS_ASPACE_HARVEST` bitmap, and the bit in it, that report
/// the page at `va` of a range starting at page-aligned `virt_base`: page `i`
/// is bit `i % 8` of byte `i / 8`. `None` only when the page index does not
/// fit a `usize`, which no harvested range reaches.
pub fn harvest_bit(virt_base: u64, va: u64) -> Option<(usize, u8)>
{
    let page = va
        .wrapping_sub(virt_base)
        .checked_div(PAGE_SIZE as u64)
        .and_then(|page| usize::try_from(page).ok())?;
    let byte = page.checked_div(8)?;
    let bit = page.checked_rem(8)?;
    Some((byte, 1u8 << bit))
}

/// Why a page of a `SYS_MEMORY_WRITE` source is not read
/// ([`AddressSpace::pin_source_frames`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceStop
{
    /// No user leaf maps the page readable, so a read of it by the caller
    /// would fault.
    Fault,
    /// The leaf names device memory or a frame at or above the top of RAM
    /// ([`thread_mem_page_check`]), which the call does not read.
    NotRam,
    /// The frame's frame-map count is saturated, so it cannot be pinned.
    Saturated,
}

/// The access a kernel copy makes to a page of the calling thread's own
/// memory ([`caller_page_check`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallerAccess
{
    /// The kernel reads the page.
    Read,
    /// The kernel writes the page.
    Write,
}

/// Whether the kernel may `access` a page of the calling thread's own memory
/// through the direct map: `leaf` is the page's user leaf
/// ([`crate::arch::current::paging::user_leaf_flags`]; `None` for a page no
/// user leaf maps) and `phys` its frame. The leaf must grant the access, as
/// the same access by the thread would need, and name normal memory below
/// `ram_top`, as [`thread_mem_page_check`] requires of a page
/// `SYS_THREAD_READ_MEM` reads.
///
/// # Errors
/// [`SourceStop::Fault`]: no leaf, or one that does not grant the access.
/// [`SourceStop::NotRam`]: an uncacheable leaf, or a frame at or above
/// `ram_top`.
pub fn caller_page_check(
    leaf: Option<crate::mm::paging::PageFlags>,
    phys: u64,
    ram_top: u64,
    access: CallerAccess,
) -> Result<(), SourceStop>
{
    let leaf = leaf
        .filter(|flags| match access
        {
            CallerAccess::Read => flags.readable,
            CallerAccess::Write => flags.writable,
        })
        .ok_or(SourceStop::Fault)?;
    thread_mem_page_check(leaf, phys, ram_top).map_err(|_| SourceStop::NotRam)
}

/// Whether `SYS_MEMORY_WRITE` may read a source page through the direct map:
/// [`caller_page_check`] for a read.
///
/// # Errors
/// As [`caller_page_check`].
pub fn memory_write_source_check(
    leaf: Option<crate::mm::paging::PageFlags>,
    phys: u64,
    ram_top: u64,
) -> Result<(), SourceStop>
{
    caller_page_check(leaf, phys, ram_top, CallerAccess::Read)
}

/// Whether `SYS_THREAD_READ_MEM` and `SYS_THREAD_WRITE_MEM` may copy a page
/// whose user leaf grants `leaf` and names the frame at `phys`, through the
/// direct map, which covers RAM below `ram_top`.
///
/// The leaf must not be uncacheable: an uncacheable leaf is device memory,
/// which `SYS_MMIO_MAP` installs and no permission change turns cacheable,
/// so any other leaf names normal memory (a Memory capability's frame, or RAM
/// the kernel mapped for init). A write-through leaf names the
/// persistent-store region, RAM whose direct-map pages write through as well
/// (`mm::paging::direct_map_page_flags`), so a copy through the direct map
/// sees and leaves what the leaf does. The frame must also lie below
/// `ram_top`: a Memory capability over firmware memory, such as the ACPI
/// RSDP page, maps write-back and may lie above RAM, where the direct map
/// does not reach.
///
/// # Errors
/// `InvalidAddress`: the leaf is uncacheable, or the frame is at or above
/// `ram_top`.
pub fn thread_mem_page_check(
    leaf: crate::mm::paging::PageFlags,
    phys: u64,
    ram_top: u64,
) -> Result<(), SyscallError>
{
    if leaf.cache == crate::mm::paging::CacheMode::Uncacheable
        || phys.saturating_add(PAGE_SIZE as u64) > ram_top
    {
        return Err(SyscallError::InvalidAddress);
    }
    Ok(())
}

/// Whether `SYS_THREAD_WRITE_MEM` may write a page whose user leaf grants
/// `leaf` and records `grant`, with `text` as the call's flag gives it;
/// `frame` reads the frame's mapping count and shared-text mark, and is
/// called only for a read-only leaf.
///
/// A writable leaf takes any write, as a store of the thread would. A
/// read-only one, such as text, needs `text`; a grant of write or execute,
/// so that the capability that mapped it let its holder change or run what
/// it holds, which a Map-only capability (a firmware table, a page lent
/// read-only) does not; and its frame mapped exactly once and not marked as
/// shared text: the frame of a read-only page mapped elsewhere too may be
/// another process's text or data, and a marked frame is text its mapper
/// shares (an image object's page), which the write would change through this
/// thread's capability for every process that maps it.
///
/// # Errors
/// - `InsufficientRights`: the leaf is read-only and `text` is
///   [`TextWrite::Refused`], or its grant holds neither write nor execute.
/// - `InvalidState`: the leaf is read-only and the frame has another
///   mapping or carries the shared-text mark.
pub fn thread_mem_write_check(
    leaf: crate::mm::paging::PageFlags,
    grant: crate::mm::paging::LeafGrant,
    text: TextWrite,
    frame: impl FnOnce() -> crate::mm::frame_map::FrameUse,
) -> Result<(), SyscallError>
{
    if leaf.writable
    {
        return Ok(());
    }
    if text == TextWrite::Refused || !(grant.writable || grant.executable)
    {
        return Err(SyscallError::InsufficientRights);
    }
    let frame = frame();
    if frame.shared_text || frame.mappings != 1
    {
        return Err(SyscallError::InvalidState);
    }
    Ok(())
}

/// Most page-table entries, at any level, one `SYS_THREAD_LIST_PAGES` call
/// examines: it bounds the time the call holds the address space's
/// `pt_lock`, as `syscall::MAX_HARVEST_PAGES` does for a harvest.
pub const PAGE_SCAN_BUDGET: usize = 4096;

/// Bytes of one large-leaf window: the 512 pages one leaf table maps, which
/// one 2 MiB leaf maps after a promotion
/// (core/kernel/docs/memory-internals.md § Large Leaves).
pub const LARGE_WINDOW_BYTES: u64 = 0x20_0000;

/// The `PAGE_RUN_*` protection `SYS_THREAD_LIST_PAGES` reports for a page
/// whose user leaf grants `leaf` and names the frame at `phys`: the leaf's
/// read, write and execute rights, and `PAGE_RUN_NO_COPY` when the
/// thread-memory syscalls refuse the page ([`thread_mem_page_check`] against
/// `ram_top`).
pub fn page_run_prot(leaf: crate::mm::paging::PageFlags, phys: u64, ram_top: u64) -> u64
{
    let mut prot = 0;
    if leaf.readable
    {
        prot |= syscall::PAGE_RUN_READ;
    }
    if leaf.writable
    {
        prot |= syscall::PAGE_RUN_WRITE;
    }
    if leaf.executable
    {
        prot |= syscall::PAGE_RUN_EXECUTE;
    }
    if thread_mem_page_check(leaf, phys, ram_top).is_err()
    {
        prot |= syscall::PAGE_RUN_NO_COPY;
    }
    prot
}

/// The `syscall::PageRun`s of one `SYS_THREAD_LIST_PAGES` call, built from its
/// pages in ascending VA order into a byte buffer, one run per
/// `size_of::<PageRun>()` bytes in the run's native layout. A page that
/// follows the open run's last page with its protection extends it; any
/// other page opens a run.
pub struct PageRuns<'a>
{
    /// The runs written, each [`PAGE_RUN_BYTES`] bytes.
    out: &'a mut [u8],
    /// Runs the buffer holds.
    capacity: usize,
    /// Runs written to `out`.
    written: usize,
    /// The run the next page may extend, not yet written.
    open: Option<syscall::PageRun>,
}

/// Bytes of one run in a [`PageRuns`] buffer.
const PAGE_RUN_BYTES: usize = core::mem::size_of::<syscall::PageRun>();

impl<'a> PageRuns<'a>
{
    /// An empty set of runs over `out`, which holds `out.len()` divided by
    /// the run size of them.
    pub fn new(out: &'a mut [u8]) -> Self
    {
        let capacity = out.len().checked_div(PAGE_RUN_BYTES).unwrap_or(0);
        Self {
            out,
            capacity,
            written: 0,
            open: None,
        }
    }

    /// Add the page at `va`, with protection `prot`. Returns `false`, adding
    /// nothing, when the page needs a run the buffer has no room for.
    pub fn push(&mut self, va: u64, prot: u64) -> bool
    {
        if let Some(run) = self.open.as_mut()
        {
            let next = run
                .pages
                .checked_mul(PAGE_SIZE as u64)
                .and_then(|bytes| run.va.checked_add(bytes));
            if run.prot == prot && next == Some(va)
            {
                // At most one run per page of the user half: no overflow.
                run.pages = run.pages.saturating_add(1);
                return true;
            }
            // The open run takes one slot and the new run another.
            if self.written.saturating_add(2) > self.capacity
            {
                return false;
            }
            let closed = *run;
            self.write(closed);
        }
        else if self.capacity == 0
        {
            return false;
        }
        self.open = Some(syscall::PageRun { va, pages: 1, prot });
        true
    }

    /// Write the open run and return the number of runs, which the first
    /// that many run sizes of the buffer hold.
    pub fn finish(mut self) -> usize
    {
        if let Some(run) = self.open.take()
        {
            self.write(run);
        }
        self.written
    }

    /// Write `run` to the next slot. Every caller has checked that a slot is
    /// free.
    fn write(&mut self, run: syscall::PageRun)
    {
        let (slots, _) = self.out.as_chunks_mut::<{ PAGE_RUN_BYTES }>();
        if let Some(slot) = slots.get_mut(self.written)
        {
            let (fields, _) = slot.as_chunks_mut::<8>();
            for (bytes, word) in fields.iter_mut().zip([run.va, run.pages, run.prot])
            {
                *bytes = word.to_ne_bytes();
            }
            self.written = self.written.saturating_add(1);
        }
    }
}

impl AddressSpace
{
    /// Drop what `flush` names on this CPU, if it runs this address space.
    ///
    /// Must run with preemption disabled.
    #[cfg(not(test))]
    fn flush_if_active(&self, flush: Flush)
    {
        use crate::arch::current::paging::{
            flush_tlb_all, inval_batch_begin, inval_batch_end, inval_page,
        };

        let current = crate::arch::current::cpu::current_cpu() as usize;
        if !self.active_cpus.test_cpu(current, Ordering::Acquire)
        {
            return;
        }
        let ranged = match flush
        {
            Flush::Leaf(va) => span_pages(va, 1),
            Flush::Pages { base, pages } => span_pages(base, pages),
            Flush::Space => None,
        };
        let Some(pages) = ranged
        else
        {
            // SAFETY: ring 0 / S-mode; a full flush drops every translation and
            // the paging-structure caches.
            unsafe { flush_tlb_all() };
            return;
        };
        // SAFETY: ring 0 / S-mode; opens the batch window the per-VA
        // invalidations below are bracketed by.
        unsafe { inval_batch_begin() };
        for virt in pages
        {
            // SAFETY: ring 0 / S-mode, inside the batch window.
            unsafe { inval_page(virt) };
        }
        // SAFETY: ring 0 / S-mode; closes the batch window opened above.
        unsafe { inval_batch_end() };
    }

    /// This space's tables for a walk that changes none of them, with preemption
    /// disabled and `pt_lock` held until the result is dropped.
    #[cfg(not(test))]
    #[inline]
    fn lock_tables(&self) -> LockedTables<'_>
    {
        self.enter();
        self.lock();
        LockedTables {
            space: self,
            // SAFETY: root_virt is this space's live root, and the lock is held
            // for as long as the result lives.
            tables: unsafe { UserTables::new(self.root_virt, &KernelPtPool) },
        }
    }

    /// Allocate a fresh user address space backed by a caller-supplied root
    /// page-table frame.
    ///
    /// Used by both typed-memory creation paths (`build_address_space` and the
    /// Phase 9 `boot_retype_aspace`): the caller passes page 1 of the
    /// create-time slab (page 0 is the wrapper page, the rest seed the
    /// page-table pool; see `core/kernel/docs/memory-internals.md` § Lifecycle).
    /// This function:
    /// 1. Zeroes the frame.
    /// 2. Copies the kernel-half PT entries (indices 256-511) from the
    ///    currently active root.
    /// 3. Returns an [`AddressSpace`] wrapping the supplied frame.
    ///
    /// # Safety
    /// `root_phys` must be a freshly-allocated, page-aligned 4 KiB physical
    /// frame mapped in the kernel direct map and not aliased anywhere.
    /// Phase 3 (page tables) must already be active.
    #[cfg(not(test))]
    pub unsafe fn new_user_with_root(root_phys: u64) -> Self
    {
        let root_virt = phys_to_virt(root_phys);

        // SAFETY: caller's contract.
        unsafe {
            core::ptr::write_bytes(root_virt as *mut u8, 0, PAGE_SIZE);
        }

        // SAFETY: root_virt is valid and page-aligned.
        unsafe {
            Self::copy_kernel_entries(root_virt);
        }

        Self {
            root_phys,
            root_virt,
            active_cpus: AtomicCpuMask::unattached(),
            pt_lock: AtomicBool::new(false),
            deferring: AtomicU32::new(0),
            tag: AtomicU16::new(0),
            tag_gen: AtomicU64::new(0),
            tlb_gen: AtomicU64::new(0),
            death_observers: crate::sched::thread::DeathObserverChain::new(),
            death_lock: crate::sync::Spinlock::new(),
            ended: false,
            end_reason: 0,
            hold: AtomicU8::new(crate::sched::hold::HoldState::Free as u8),
        }
    }

    /// Copy entries 256–511 from the currently active page table root into
    /// the new user page table at `new_root_virt`.
    ///
    /// # Safety
    /// Both the current root and `new_root_virt` must be valid, 4 KiB-aligned
    /// kernel virtual addresses mapped R/W in the direct physical map.
    #[cfg(not(test))]
    unsafe fn copy_kernel_entries(new_root_virt: u64)
    {
        use crate::arch::current::paging::read_root_phys;

        // SAFETY: read_root_phys reads CR3/satp; caller contract ensures paging is active.
        let current_root_phys = unsafe { read_root_phys() };
        let current_root_virt = phys_to_virt(current_root_phys);

        // Entries 256–511 are the upper half of each root's 512 entries.
        let src = (current_root_virt as *const u64).wrapping_add(256);
        let dst = (new_root_virt as *mut u64).wrapping_add(256);

        // SAFETY: both src and dst are valid kernel virtual addresses within
        // 4 KiB page table frames; the 256 u64 copy (2048 bytes) stays within bounds.
        unsafe {
            core::ptr::copy_nonoverlapping(src, dst, 256);
        }
    }

    /// Bind a terminal-end observer, or — if this address space has already
    /// ended — return the retained reason for the caller to deliver
    /// to the new observer immediately.
    ///
    /// The address-space half of `SYS_CAP_BIND_DEATH`, whose thread half is
    /// [`crate::sched::bind_or_retained`]. Serialises on `death_lock` against the
    /// terminal-end record ([`crate::sched::record_aspace_end`]),
    /// so an end concurrent with a bind is delivered exactly once and never
    /// dropped — closing the bind-after-end window for an observer bound after
    /// the space was already running.
    ///
    /// Returns `Ok(None)` if `node` was linked, holding a reference on `eq`
    /// that the address space's teardown releases
    /// ([`Self::take_death_observers`]); `Ok(Some(reason))` if the space
    /// already ended (the caller posts `reason` to `eq` and returns `node`
    /// to its pool; no reference is taken); `Err(OutOfMemory)` if `node` is
    /// null (the queue had no free node) and the space has not ended; or
    /// `Err(QuotaExceeded)` if `eq`'s reference count is at its limit.
    ///
    /// # Safety
    /// `this` must be a valid `AddressSpace` pointer and `eq` a live
    /// `EventQueueObject` the caller pins for the call; `node` must be null or
    /// a node of `eq`'s pool on no list. The caller must NOT hold
    /// `death_lock`.
    #[cfg(not(test))]
    pub unsafe fn bind_or_retained(
        this: *mut Self,
        eq: *mut crate::cap::object::EventQueueObject,
        node: *mut crate::sched::thread::DeathObserver,
        correlator: u64,
    ) -> Result<Option<u64>, syscall::SyscallError>
    {
        // SAFETY: this validated by caller.
        let death_lock = unsafe { &(*this).death_lock };
        // SAFETY: lock_raw is paired with an unlock_raw on every path.
        let saved = unsafe { death_lock.lock_raw() };
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access reads a terminal-end field of this, which the held death_lock \
                      serialises"
        )]
        // SAFETY: ended/end_reason read under death_lock.
        let (ended, reason) = unsafe { ((*this).ended, (*this).end_reason) };
        let result = if ended
        {
            Ok(Some(reason))
        }
        else if node.is_null()
        {
            Err(syscall::SyscallError::OutOfMemory)
        }
        else
        {
            // The binding's reference is checked against REF_COUNT_LIMIT, as
            // the thread bind's is, and taken while the caller's pin holds
            // `eq`.
            // SAFETY: eq is a live EventQueueObject the caller pins (contract).
            let referenced = unsafe { (*eq).header.try_inc_ref() };
            referenced.map(|()| {
                // SAFETY: node is eq's and unlinked (contract); death_lock is
                // held.
                unsafe { (*node).correlator = correlator };
                // SAFETY: this validated by caller; death_observers is
                // serialised by the held death_lock.
                let chain = unsafe { &mut (*this).death_observers };
                // SAFETY: node is valid and on no list (contract), and the
                // reference just taken keeps its queue, which holds it, alive
                // for its membership; death_lock is held.
                unsafe { chain.push(node) };
                None
            })
        };
        // SAFETY: paired with the lock_raw above.
        unsafe { death_lock.unlock_raw(saved) };
        result
    }

    /// Record the address space's terminal end (a terminal fault or a
    /// `SYS_ASPACE_EXIT` of one of its threads) and return the first node of
    /// the observer chain, read under `death_lock`, when this end is the
    /// space's first; return null on any later end, which records nothing.
    ///
    /// The address space ends once: only the end that sets `ended` returns
    /// the chain, so its observers are posted once, with the retained reason,
    /// however many of its threads fault or exit, and on however many CPUs at
    /// once (each takes `death_lock`, and only the first holder finds the
    /// flag clear). The terminal-end post walks the chain from the returned
    /// node outside the lock, after the ending thread's `Exited` commit (a
    /// linked node's links never change until the teardown takes the chain);
    /// recording the reason lets `retained_end` read it back and a later
    /// `bind_or_retained` deliver it to an observer bound after the end, and
    /// stops any further link.
    ///
    /// # Safety
    /// `this` must be a valid `AddressSpace` pointer. The caller must NOT hold
    /// `death_lock`.
    #[cfg(not(test))]
    pub unsafe fn record_end_and_snapshot(
        this: *mut Self,
        reason: u64,
    ) -> *mut crate::sched::thread::DeathObserver
    {
        // SAFETY: this validated by caller.
        let death_lock = unsafe { &(*this).death_lock };
        // SAFETY: lock_raw paired with the unlock_raw below.
        let saved = unsafe { death_lock.lock_raw() };
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access is to a terminal-end field or the observer chain of this, \
                      which the held death_lock serialises"
        )]
        // SAFETY: this validated by caller; fields read and written under
        // death_lock.
        let first = unsafe {
            if (*this).ended
            {
                core::ptr::null_mut()
            }
            else
            {
                (*this).ended = true;
                (*this).end_reason = reason;
                (*this).death_observers.first()
            }
        };
        // SAFETY: paired with the lock_raw above.
        unsafe { death_lock.unlock_raw(saved) };
        first
    }

    /// The retained terminal-end reason (`EXIT_FAULT_BASE + vector` or
    /// `EXIT_RUN_LIMIT` for a fault, the encoded exit code for an exit, `0` among them), or `None`
    /// while this address space has not ended. Read under `death_lock`, so it
    /// never sees the flag without its reason. Backs `SYS_CAP_INFO`'s
    /// `CAP_INFO_ASPACE_END`.
    ///
    /// # Safety
    /// `this` must be a valid `AddressSpace` pointer. The caller must NOT hold
    /// `death_lock`.
    #[cfg(not(test))]
    pub unsafe fn retained_end(this: *const Self) -> Option<u64>
    {
        // SAFETY: this validated by caller.
        let death_lock = unsafe { &(*this).death_lock };
        // SAFETY: lock_raw paired with the unlock_raw below.
        let saved = unsafe { death_lock.lock_raw() };
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access reads a terminal-end field of this, which the held death_lock \
                      serialises"
        )]
        // SAFETY: this validated by caller; fields read under death_lock.
        let retained = unsafe { (*this).ended.then_some((*this).end_reason) };
        // SAFETY: paired with the lock_raw above.
        unsafe { death_lock.unlock_raw(saved) };
        retained
    }

    /// Empty the observer chain for the address space's teardown, returning
    /// its first node; the caller now owns every node reachable from it and
    /// the `EventQueueObject` reference each holds, and MUST return each node
    /// and release each reference.
    ///
    /// # Safety
    /// `this` must be a valid `AddressSpace` whose teardown is running: no
    /// capability, binding, or bound thread reaches it any more, so no bind
    /// or terminal-end post can race the call. The caller must NOT hold
    /// `death_lock`.
    #[cfg(not(test))]
    pub unsafe fn take_death_observers(this: *mut Self)
    -> *mut crate::sched::thread::DeathObserver
    {
        // SAFETY: this is valid (contract).
        let death_lock = unsafe { &(*this).death_lock };
        // SAFETY: lock_raw paired with the unlock_raw below; death_lock is
        // taken for the field-ownership rule though nothing can contend it
        // here.
        let saved = unsafe { death_lock.lock_raw() };
        // SAFETY: this is valid; the chain is taken under death_lock.
        let taken = unsafe { (*this).death_observers.take() };
        // SAFETY: paired with the lock_raw above.
        unsafe { death_lock.unlock_raw(saved) };
        taken
    }

    /// Map `virt` → `phys` as a 4 KiB page with the given permission flags,
    /// whose [`LeafGrant`](crate::mm::paging::LeafGrant) is those flags: no
    /// capability installed the leaf, so no permission change widens it.
    ///
    /// The Phase 9 maps of init's image, `InitInfo` region and stack, whose
    /// page-table frames come from [`crate::mm::kernel_pt_pool`]. The map
    /// syscalls draw theirs from the address space's own pool: every address
    /// space records its create-time donation before it is published
    /// (`AddressSpaceObject::require_create_donation`).
    ///
    /// # Errors
    /// As [`Edit::map`]'s.
    ///
    /// # Safety
    /// `virt` is page-aligned and in the user half, and `phys` is a
    /// 4 KiB-aligned frame. The caller holds no lock.
    #[cfg(not(test))]
    pub unsafe fn map_page(
        &self,
        virt: u64,
        phys: u64,
        flags: crate::mm::paging::PageFlags,
    ) -> Result<(), ()>
    {
        let grant = crate::mm::paging::LeafGrant::of(flags);
        // SAFETY: the caller's contract; the edit only maps, from the kernel's
        // page-table pool.
        unsafe { Edit::map_page(self, &KernelPtPool, virt, phys, flags, grant) }
    }

    /// Map each page of an ELF LOAD `segment` into this address space.
    ///
    /// Permissions are derived from `segment.flags`:
    /// - `Read`        → R-- (readable, not writable, not executable)
    /// - `ReadWrite`   → RW- (readable, writable; W^X: not executable)
    /// - `ReadExecute` → R-X (readable, executable; W^X: not writable)
    ///
    /// Physical addresses come from `segment.phys_addr`, mapped sequentially
    /// in 4 KiB increments across `segment.size` bytes (rounded up to pages).
    ///
    /// # Errors
    /// `Err` when a page fails to map, or when the segment's virtual or
    /// physical pages pass the end of the address space.
    ///
    /// # Safety
    /// `segment` must be a valid, bootloader-provided `InitSegment`.
    #[cfg(not(test))]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the u64→usize in-page offset (at most 0xFFF) and segment size (an init ELF \
                  segment, bounded by the user address-space size) feed the page-count arithmetic"
    )]
    pub unsafe fn map_segment(&self, segment: &InitSegment) -> Result<(), ()>
    {
        let flags = match segment.flags
        {
            SegmentFlags::Read => crate::mm::paging::PageFlags {
                readable: true,
                writable: false,
                executable: false,
                cache: crate::mm::paging::CacheMode::WriteBack,
            },
            SegmentFlags::ReadWrite => crate::mm::paging::PageFlags {
                readable: true,
                writable: true,
                executable: false,
                cache: crate::mm::paging::CacheMode::WriteBack,
            },
            SegmentFlags::ReadExecute => crate::mm::paging::PageFlags {
                readable: true,
                writable: false,
                executable: true,
                cache: crate::mm::paging::CacheMode::WriteBack,
            },
        };

        // Align virt and phys down to 4 KiB page boundaries for page table
        // mapping. The in-page offset is preserved implicitly: the CPU adds
        // (virt_addr & 0xFFF) to the physical frame address at access time.
        //
        // Example: virt_addr=0x201120 (off=0x120), phys_addr=0x1e1a6120
        //   → map virtual page 0x201000 → physical frame 0x1e1a6000
        //   → CPU translates 0x201120 → 0x1e1a6000 + 0x120 = 0x1e1a6120 ✓
        //
        // page_count includes the in-page offset so a segment that crosses a
        // page boundary gets enough pages mapped.
        // A segment whose pages pass the end of the address space is
        // malformed, and fails.
        let in_page_off = (segment.virt_addr & 0xFFF) as usize;
        let page_count = in_page_off
            .checked_add(segment.size as usize)
            .ok_or(())?
            .div_ceil(PAGE_SIZE)
            .max(1);
        let virt_base = segment.virt_addr & !0xFFFu64; // page-aligned virtual
        let phys_base = segment.phys_addr & !0xFFFu64; // page-aligned physical frame
        let virts = span_pages(virt_base, page_count).ok_or(())?;
        let physes = span_pages(phys_base, page_count).ok_or(())?;
        for (virt, phys) in virts.zip(physes)
        {
            // SAFETY: segment is bootloader-provided; caller's safety contract.
            unsafe {
                self.map_page(virt, phys, flags)?;
            }
        }
        Ok(())
    }

    /// Unmap each of the `page_count` pages from `virt_base` that still maps
    /// the matching page of the physical span from `phys_base`, leaving any
    /// page the user has since unmapped or remapped to other memory in place,
    /// after which no CPU uses such a page through the span: each piece that
    /// unmapped one, or that found another edit's invalidation still to come, is
    /// invalidated on every CPU that runs this address space. Returns the number
    /// of pages unmapped.
    ///
    /// Withdraws a `SYS_MMIO_MAP` mapping when its `Mmio` object is freed
    /// (`MmioObject::withdraw_mappings`). Intermediate page tables stay. The
    /// span is withdrawn in the 2 MiB pieces of [`region_pieces`], each one
    /// [`Edit`] ([`Edit::unmap_if_phys`]), and its pages are as many as the
    /// device region holds, so the walk takes this CPU's pending interrupts
    /// between two pieces (`cap::object::interrupt_window`), with no lock held.
    ///
    /// # Safety
    /// The span `[virt_base, virt_base + page_count * PAGE_SIZE)` must lie in
    /// the user half and `virt_base` must be page-aligned; `aso` must wrap
    /// *this* `AddressSpace`. No lock is held, and the caller runs where an
    /// interrupt window may open.
    #[cfg(not(test))]
    pub unsafe fn unmap_region_if_phys(
        &self,
        virt_base: u64,
        page_count: usize,
        phys_base: u64,
        aso: &crate::cap::object::AddressSpaceObject,
    ) -> usize
    {
        // A physical span past the end of the address space maps nowhere; the
        // virtual one is in the user half (contract).
        if span_pages(phys_base, page_count).is_none()
        {
            return 0;
        }
        let mut unmapped = 0usize;
        let mut windows = crate::cap::object::BatchWindows::new(1);
        for (base, pages) in region_pieces(virt_base, page_count)
        {
            if windows.step()
            {
                // No lock is held between two pieces (above).
                crate::cap::object::interrupt_window();
            }
            // The piece's frames start as far into the physical span as the
            // piece into the virtual one, inside the span checked above.
            let phys = phys_base.wrapping_add(base.wrapping_sub(virt_base));
            // SAFETY: the piece lies in the caller's span, aso wraps this space,
            // and no lock is held (contract).
            let piece = unsafe { Edit::piece(self, aso, base, pages) }.unmap_if_phys(phys);
            // At most page_count, so the count never saturates.
            unmapped = unmapped.saturating_add(piece);
        }
        unmapped
    }

    /// Whether one of the `page_count` pages from `virt_base` maps the matching
    /// page of the physical span from `phys_base`: whether
    /// [`unmap_region_if_phys`](Self::unmap_region_if_phys) would find a page to
    /// unmap. The walk stops at the first such page, and goes by the same
    /// pieces, each one [`Edit`] ([`Edit::maps_if_phys`]), with an interrupt
    /// window between two. On `false`, no CPU can use a page of the physical
    /// span through these addresses any more.
    ///
    /// A `SYS_MMIO_MAP` that finds every mapping record of its `Mmio` object
    /// taken asks it of each (`cap::mmio_mappings`).
    ///
    /// # Safety
    /// As [`unmap_region_if_phys`](Self::unmap_region_if_phys).
    #[cfg(not(test))]
    pub unsafe fn maps_region_page(
        &self,
        virt_base: u64,
        page_count: usize,
        phys_base: u64,
        aso: &crate::cap::object::AddressSpaceObject,
    ) -> bool
    {
        // As in `unmap_region_if_phys`.
        if span_pages(phys_base, page_count).is_none()
        {
            return false;
        }
        let mut windows = crate::cap::object::BatchWindows::new(1);
        region_pieces(virt_base, page_count).any(|(base, pages)| {
            if windows.step()
            {
                // No lock is held between two pieces.
                crate::cap::object::interrupt_window();
            }
            let phys = phys_base.wrapping_add(base.wrapping_sub(virt_base));
            // SAFETY: the piece lies in the caller's span, aso wraps this space,
            // and no lock is held (contract).
            unsafe { Edit::piece(self, aso, base, pages) }.maps_if_phys(phys)
        })
    }

    /// Lower the frame-map count of the frames this address space's user half
    /// maps through its next leaf table, from `*from` on, which starts at 0 and
    /// is where the next call goes on
    /// (core/kernel/docs/memory-internals.md § Frame Map Table); returns
    /// whether one is left. Leaves the page tables as they are.
    ///
    /// Run by the `AddressSpace` teardown once no CPU has the space loaded and
    /// every bound thread is stopped, so no leaf can be used again: the tag is
    /// flushed before any later space runs under it.
    ///
    /// The teardown reads every entry of every table the space holds, as many
    /// as its owner paid for, one call each: a call makes at most 512 frame-map
    /// updates.
    ///
    /// # Safety
    /// The address space is being reclaimed: no CPU has it active, no thread
    /// can run in it, and nothing maps or unmaps in it any more.
    #[cfg(not(test))]
    pub unsafe fn release_frames_step(&self, from: &mut u64) -> bool
    {
        // SAFETY: root_virt is this space's root, and nothing else reaches the
        // tree any more (contract).
        let tables = unsafe { UserTables::new(self.root_virt, &KernelPtPool) };
        let next = tables.next_leaves(*from, crate::mm::frame_map::lower);
        *from = next.unwrap_or(0);
        next.is_some()
    }

    /// Set bit `i % 8` of `bitmap[i / 8]` for each mapped page `i` of
    /// `[virt_base, virt_base + page_count * PAGE_SIZE)` whose accessed bit is
    /// set, under `pt_lock`, changing no leaf; an unmapped page's bit is left
    /// as it is. Returns the number of pages reported. The first half of a
    /// harvest; [`clear_accessed`](Self::clear_accessed) is the second
    /// ([memory-internals.md](../../docs/memory-internals.md) § Accessed Bits).
    ///
    /// # Safety
    /// The range must lie in the user half, and `bitmap` must hold at least
    /// `page_count.div_ceil(8)` bytes.
    #[cfg(not(test))]
    pub unsafe fn read_accessed(&self, virt_base: u64, page_count: usize, bitmap: &mut [u8])
    -> u64
    {
        let mut accessed = 0u64;
        self.lock_tables()
            .read_accessed(virt_base, page_count, &mut |va| {
                if let Some((index, bit)) = harvest_bit(virt_base, va)
                    && let Some(byte) = bitmap.get_mut(index)
                {
                    *byte |= bit;
                }
                // At most `page_count` pages are reported.
                accessed = accessed.saturating_add(1);
            });
        accessed
    }

    /// Clear the accessed bit of each page of
    /// `[virt_base, virt_base + page_count * PAGE_SIZE)` that `bitmap` reports
    /// (as [`read_accessed`](Self::read_accessed) wrote it) and that is still
    /// mapped, in one [`Edit`] ([`Edit::clear_accessed`]). A page that gained the
    /// bit after the read is not reported, so it keeps the bit for the next
    /// harvest. A large leaf's bit is cleared only when the range covers its
    /// whole window and `bitmap` reports every page of it; with
    /// [`WarmLargeLeaf::Split`], a large leaf with the bit set and a reported
    /// page in the range is demoted instead, and its reported pages are cleared
    /// as 4 KiB leaves (core/kernel/docs/memory-internals.md § Large Leaves).
    ///
    /// # Safety
    /// As [`read_accessed`](Self::read_accessed); `aso` wraps *this*
    /// `AddressSpace`. The caller holds no lock.
    #[cfg(not(test))]
    pub unsafe fn clear_accessed(
        &self,
        virt_base: u64,
        page_count: usize,
        bitmap: &[u8],
        aso: &crate::cap::object::AddressSpaceObject,
        warm: WarmLargeLeaf,
    )
    {
        let reported = |va| {
            harvest_bit(virt_base, va)
                .and_then(|(index, bit)| Some(bitmap.get(index)? & bit != 0))
                .unwrap_or(false)
        };
        // SAFETY: the caller's contract.
        unsafe { Edit::piece(self, aso, virt_base, page_count) }.clear_accessed(&reported, warm);
    }

    /// Make each 2 MiB window of this address space that meets `[lo, hi)` one
    /// large leaf when its 512 pages are one translation of write-back user
    /// memory (and, on x86-64, never executable) and its leaf table came from
    /// `aso`'s pool; returns the number of windows promoted. Run by
    /// `SYS_MEM_MAP` over the range it mapped, and by `SYS_MEM_PROTECT` over
    /// the windows its pages left possibly one translation
    /// ([`Edit::protect`]; core/kernel/docs/memory-internals.md § Large Leaves).
    ///
    /// Each [`Edit::promote`] examines at most [`PROMOTE_BATCH`] windows under
    /// one `pt_lock` hold. A window not yet filled costs a descent and at most
    /// two entry reads. The caller chooses the range, so this CPU takes its
    /// pending interrupts between two holds (`cap::object::interrupt_window`).
    ///
    /// # Safety
    /// `[lo, hi)` is page-aligned and lies in the user half, and `aso` must
    /// wrap *this* `AddressSpace`. The caller holds no lock.
    #[cfg(not(test))]
    pub unsafe fn promote_windows(
        &self,
        lo: u64,
        hi: u64,
        aso: &crate::cap::object::AddressSpaceObject,
    ) -> usize
    {
        const BATCH_BYTES: u64 = LARGE_WINDOW_BYTES * PROMOTE_BATCH as u64;
        let mut window = lo & !(LARGE_WINDOW_BYTES - 1);
        let mut promoted = 0usize;
        let mut windows = crate::cap::object::BatchWindows::new(1);
        while window < hi
        {
            if windows.step()
            {
                // No lock is held here (the caller holds none, contract).
                crate::cap::object::interrupt_window();
            }
            // hi lies in the user half, so the batch's end does not wrap.
            let end = window.wrapping_add(BATCH_BYTES).min(hi);
            // window is below hi, so the difference does not wrap: at most a
            // batch's pages.
            let pages = end
                .wrapping_sub(window)
                .checked_div(PAGE_SIZE as u64)
                .and_then(|pages| usize::try_from(pages).ok())
                .unwrap_or(0);
            // SAFETY: the caller's contract; window is 2 MiB-aligned and below
            // hi.
            let count = unsafe { Edit::piece(self, aso, window, pages) }.promote();
            window = end;
            // Bounded by the windows of the user half.
            promoted = promoted.saturating_add(count);
        }
        promoted
    }

    /// Add the mapped user pages of `[start, hi)` to `runs` in VA order, each
    /// with its protection ([`page_run_prot`]), under `pt_lock`, examining at
    /// most [`PAGE_SCAN_BUDGET`] page-table entries. Returns the first VA not
    /// listed: where the budget ran out or `runs` filled, or `hi` once the
    /// span is listed. A leaf with no user access is not a user page and is
    /// passed over.
    ///
    /// # Safety
    /// `start` must be page-aligned and `[start, hi)` must lie in the user
    /// half. The caller holds no `pt_lock`.
    #[cfg(not(test))]
    pub unsafe fn list_pages(&self, start: u64, hi: u64, runs: &mut PageRuns<'_>) -> u64
    {
        use crate::arch::current::paging::user_leaf_flags;

        let ram_top = crate::mm::init::ram_top();
        self.lock_tables()
            .scan(start, hi, PAGE_SCAN_BUDGET, &mut |va, phys, pte| {
                user_leaf_flags(pte)
                    .is_none_or(|flags| runs.push(va, page_run_prot(flags, phys, ram_top)))
            })
    }

    /// Copy between `span` of this address space and a kernel buffer of its
    /// size through the kernel's direct map, for `SYS_THREAD_READ_MEM` and
    /// `SYS_THREAD_WRITE_MEM`. All or nothing: under `pt_lock` every page of
    /// the span is checked first, then copied, so an unmap or remap, which
    /// takes the same lock, cannot run between the check and the copy, and the
    /// frames stay mapped (and so unfreed) until the copy ends.
    ///
    /// Each page must be mapped by a 4 KiB user leaf of normal memory below
    /// the top of RAM ([`thread_mem_page_check`]); a
    /// write needs the leaf writable, or [`TextWrite::Permitted`] with a
    /// grant of write or execute and the frame mapped once and unmarked
    /// ([`thread_mem_write_check`]). The thread's own access
    /// rights do not gate a read, so an execute-only page reads. A write's
    /// caller synchronises instruction fetch afterwards, whatever the leaves
    /// grant: a writable page's frame may be mapped executable elsewhere.
    ///
    /// # Errors
    /// - `InvalidAddress`: a page is unmapped, mapped by no 4 KiB user leaf,
    ///   device memory (an uncacheable leaf; its frame need not be RAM the
    ///   direct map covers), or a frame at or above the top of RAM.
    /// - `InsufficientRights`, `InvalidState`: a write the leaf refuses
    ///   ([`thread_mem_write_check`]).
    ///
    /// # Safety
    /// The address space must stay allocated for the call (the caller holds
    /// a reference on its object). The caller holds no `pt_lock` and no lock a
    /// shootdown IPI's handler takes.
    #[cfg(not(test))]
    pub unsafe fn copy_user_bytes(
        &self,
        span: UserSpan<Target>,
        mut copy: UserCopy<'_>,
    ) -> Result<(), SyscallError>
    {
        use crate::arch::current::cpu::copy_once;
        use crate::arch::current::paging::{user_leaf_flags, user_leaf_grant};

        let (buffer, write) = match &copy
        {
            UserCopy::Read(dst) => (dst.len(), None),
            UserCopy::Write { src, text } => (src.len(), Some(*text)),
        };
        let (va, len) = (span.base(), span.copy_size(buffer));
        let ram_top = crate::mm::init::ram_top();
        let tables = self.lock_tables();
        let checked = (|| {
            for span in page_spans(va, len)
            {
                let (phys, pte) = tables
                    .translate(span.page)
                    .ok_or(SyscallError::InvalidAddress)?;
                let flags = user_leaf_flags(pte).ok_or(SyscallError::InvalidAddress)?;
                thread_mem_page_check(flags, phys, ram_top)?;
                if let Some(text) = write
                {
                    thread_mem_write_check(flags, user_leaf_grant(pte), text, || {
                        crate::mm::frame_map::frame_use(phys)
                    })?;
                }
            }
            Ok(())
        })();
        if checked.is_ok()
        {
            for span in page_spans(va, len)
            {
                // The check pass found every page mapped under this hold, so the
                // translation repeats.
                let Some((phys, _)) = tables.translate(span.page)
                else
                {
                    continue;
                };
                let frame = phys_to_virt(phys) as *mut u8;
                // The check pass found the frame's leaf not uncacheable and
                // the frame below the top of RAM (thread_mem_page_check). Such
                // a user leaf names normal memory (a Memory capability's
                // frame, or RAM the kernel mapped for init): SYS_MMIO_MAP
                // installs device frames uncacheable, and UserTables::protect
                // keeps a leaf's memory type. The direct map covers every
                // frame below the top of RAM but the kernel's stack guard
                // pages, which no user leaf maps, so `frame` is a mapped alias
                // of it, of the frame's own memory type
                // (mm::paging::direct_map_page_flags). The frame is mapped in this
                // space, which pt_lock keeps mapped and so unfreed;
                // in_page + n <= PAGE_SIZE, and the buffer offset + n <= len,
                // by page_spans.
                let (from, to) = match &mut copy
                {
                    UserCopy::Read(dst) =>
                    {
                        // SAFETY: in_page < PAGE_SIZE (page_spans), so the
                        // offset stays in the frame's page.
                        let from = unsafe { frame.add(span.in_page) };
                        // SAFETY: offset + n <= len, the buffer's length
                        // (page_spans), so the offset stays in dst.
                        let to = unsafe { dst.as_mut_ptr().add(span.offset) };
                        (from.cast_const(), to)
                    }
                    UserCopy::Write { src, .. } =>
                    {
                        // SAFETY: offset + n <= len, the buffer's length
                        // (page_spans), so the offset stays in src.
                        let from = unsafe { src.as_ptr().add(span.offset) };
                        // SAFETY: in_page < PAGE_SIZE (page_spans), so the
                        // offset stays in the frame's page.
                        let to = unsafe { frame.add(span.in_page) };
                        (from, to)
                    }
                };
                // SAFETY: one side is n bytes of the mapped, unfreed frame and
                // the other n bytes of the kernel buffer, which no user mapping
                // names, so the two are disjoint and neither faults (above).
                // User code may write the frame meanwhile, which copy_once
                // admits.
                unsafe { copy_once(to, from, span.len) };
            }
        }
        checked
    }

    /// Copy between a kernel buffer and `span` of this address space, the
    /// calling thread's own memory, of the buffer's size, through the direct
    /// map. Every page is checked under `pt_lock`
    /// ([`caller_page_check`]) and the bytes move under the same hold, so no
    /// unmap or remap of the span falls between the check and the copy. The
    /// kernel thus touches no device memory for the copy, whatever the caller
    /// maps there, and takes no fault. The copy sets no accessed or dirty
    /// bit in the span's leaves.
    ///
    /// Nothing is copied when a page fails the check.
    ///
    /// # Errors
    /// - [`RestartableError::Faulted`]: a page that no 4 KiB user leaf maps
    ///   granting the access the copy makes, at which the same copy by the
    ///   thread would fault. The fault's address is the span's first byte in
    ///   that page, the address a copy through the thread's page tables would
    ///   fault at.
    /// - [`RestartableError::Failed`] with `InvalidAddress`: a page of device
    ///   memory (an uncacheable leaf) or a frame at or above the top of RAM.
    ///
    /// # Safety
    /// The address space must be the calling thread's, which keeps it
    /// allocated for the call. The caller holds no `pt_lock` and no lock a
    /// shootdown IPI's handler takes.
    #[cfg(not(test))]
    pub unsafe fn copy_caller_memory(
        &self,
        span: UserSpan<Caller>,
        mut copy: CallerCopy<'_>,
    ) -> Result<(), crate::uaccess::RestartableError>
    {
        use crate::arch::current::cpu::copy_once;
        use crate::arch::current::paging::user_leaf_flags;
        use crate::uaccess::{RestartableError, UserCopyFault};

        let (buffer, access) = match &copy
        {
            CallerCopy::From(dst) => (dst.len(), CallerAccess::Read),
            CallerCopy::To(src) => (src.len(), CallerAccess::Write),
        };
        let (va, len) = (span.base(), span.copy_size(buffer));
        let ram_top = crate::mm::init::ram_top();
        let tables = self.lock_tables();
        let checked = page_spans(va, len).try_for_each(|span| {
            let (phys, flags) = match tables.translate(span.page)
            {
                Some((phys, pte)) => (phys, user_leaf_flags(pte)),
                None => (0, None),
            };
            caller_page_check(flags, phys, ram_top, access).map_err(|stop| match stop
            {
                SourceStop::Fault => RestartableError::Faulted(UserCopyFault {
                    // offset < len, inside the caller's span.
                    va: va.wrapping_add(span.offset as u64),
                    write: access == CallerAccess::Write,
                }),
                // The check returns no `Saturated`, which only a pin does.
                SourceStop::NotRam | SourceStop::Saturated =>
                {
                    RestartableError::Failed(SyscallError::InvalidAddress)
                }
            })
        });
        if checked.is_ok()
        {
            for span in page_spans(va, len)
            {
                // The check pass found every page mapped under this hold, so the
                // translation repeats.
                let Some((phys, _)) = tables.translate(span.page)
                else
                {
                    continue;
                };
                let frame = phys_to_virt(phys) as *mut u8;
                // The check pass found the frame's leaf write-back and the
                // frame below the top of RAM (caller_page_check), so `frame`
                // is a mapped write-back alias of normal memory, as in
                // copy_user_bytes. The frame is mapped in this space, which
                // pt_lock keeps mapped and so unfreed; in_page + n <=
                // PAGE_SIZE, and the buffer offset + n <= len, by page_spans.
                let (from, to) = match &mut copy
                {
                    CallerCopy::From(dst) =>
                    {
                        // SAFETY: in_page < PAGE_SIZE (page_spans), so the
                        // offset stays in the frame's page.
                        let from = unsafe { frame.add(span.in_page) };
                        // SAFETY: offset + n <= len, the buffer's length
                        // (page_spans), so the offset stays in dst.
                        let to = unsafe { dst.as_mut_ptr().add(span.offset) };
                        (from.cast_const(), to)
                    }
                    CallerCopy::To(src) =>
                    {
                        // SAFETY: offset + n <= len, the buffer's length
                        // (page_spans), so the offset stays in src.
                        let from = unsafe { src.as_ptr().add(span.offset) };
                        // SAFETY: in_page < PAGE_SIZE (page_spans), so the
                        // offset stays in the frame's page.
                        let to = unsafe { frame.add(span.in_page) };
                        (from, to)
                    }
                };
                // SAFETY: one side is n bytes of the mapped, unfreed frame and
                // the other n bytes of the kernel buffer, which no user mapping
                // names, so the two are disjoint and neither faults (above).
                // User code may write the frame meanwhile, which copy_once
                // admits.
                unsafe { copy_once(to, from, span.len) };
            }
        }
        checked
    }

    /// Translate the pages of `src`, page-aligned and whole pages of this
    /// address space, in ascending order, for one batch of `SYS_MEMORY_WRITE`,
    /// and hand each page's frame to `pin` under `pt_lock`, which raises its
    /// frame-map count. Each page must pass [`memory_write_source_check`].
    /// Stops at the first page that fails it or whose frame `pin` refuses.
    ///
    /// The lock is held only for the walk and the pins, not for the copy that
    /// reads the frames afterwards. A pinned frame stays reserved after the lock
    /// is released, whatever an unmap does to its leaf. It was mapped when it
    /// was pinned, so its count has not dropped to zero since, and a retype,
    /// which carves only frames whose count is zero (§ Frame Map Table), cannot
    /// carve it until the pin drops. The pin counts in the frame's mapping
    /// count, which `SYS_CAP_INFO`'s `CAP_INFO_MEMORY_MAPPINGS` reports, so a
    /// server that waits for that count to fall after a revoke sees the pin.
    ///
    /// # Errors
    /// `(taken, stop)`: the pages handed to `pin` before the walk stopped at
    /// page `taken`, and why: [`SourceStop::Fault`] or [`SourceStop::NotRam`]
    /// from the check, or [`SourceStop::Saturated`] when `pin` refused the
    /// frame.
    ///
    /// # Safety
    /// The address space must be the calling thread's and stay allocated for the
    /// call. The caller holds no `pt_lock` and no lock a shootdown IPI's handler
    /// takes. `pin` must not block or take a lock.
    #[cfg(not(test))]
    pub unsafe fn pin_source_frames(
        &self,
        src: UserSpan<Caller>,
        mut pin: impl FnMut(u64) -> Result<(), ()>,
    ) -> Result<(), (usize, SourceStop)>
    {
        use crate::arch::current::paging::user_leaf_flags;

        let ram_top = crate::mm::init::ram_top();
        let tables = self.lock_tables();
        let mut walk = || {
            for (index, page) in page_spans(src.base(), src.size()).enumerate()
            {
                let (phys, flags) = match tables.translate(page.page)
                {
                    Some((phys, pte)) => (phys, user_leaf_flags(pte)),
                    None => (0, None),
                };
                memory_write_source_check(flags, phys, ram_top).map_err(|stop| (index, stop))?;
                pin(phys).map_err(|()| (index, SourceStop::Saturated))?;
            }
            Ok(())
        };
        walk()
    }

    /// Activate this address space on the current CPU.
    ///
    /// With tagging disabled this writes the page-table root with a full TLB
    /// flush (x86-64 CR3 write; RISC-V `satp` + `sfence.vma`). With tagging
    /// enabled it loads the root under this space's hardware tag **without**
    /// flushing, then flushes only that tag if a per-CPU generation check shows
    /// the tag was reissued to a different space or accrued unmaps while this
    /// CPU was switched away.
    ///
    /// The caller (scheduler / first user entry) MUST have marked this CPU
    /// active on this space (`mark_active_on_cpu`) before calling, both so the
    /// space cannot be selected as its own eviction victim and so the Dekker
    /// fence below has an active-bit store to order against (see
    /// `core/kernel/docs/memory-internals.md` § Context Switch TLB Handling).
    /// It MUST be active on no other space: the claim can wait for the tag
    /// pool, whose holder can be waiting for a space this CPU is active on
    /// ([`activate_if_tagged`](Self::activate_if_tagged) never waits).
    ///
    /// # Safety
    /// Must be called at ring 0 / S-mode. After this call, all virtual
    /// addresses are resolved through this address space's page tables.
    #[cfg(not(test))]
    pub unsafe fn activate(&self)
    {
        use crate::arch::current::paging::activate;
        use crate::mm::tag_allocator;

        // The scheduler published this CPU's active bit (Release) before calling.
        // This fence orders that store before the walks that follow the load of
        // the root and before the tag/generation reads below, forming the
        // activate side of the unmap and eviction Dekker exclusions (paired with
        // the SeqCst fences in `invalidate` and in `tag_allocator::claim`'s
        // eviction; see core/kernel/docs/memory-internals.md § SMP TLB
        // Shootdown). Without it a CPU could miss an unmap that did not IPI it
        // and later run a stale translation, tagged or not.
        core::sync::atomic::fence(Ordering::SeqCst);

        if !tag_allocator::tagging_enabled()
        {
            // SAFETY: caller's contract; root_phys is a valid page table root.
            unsafe {
                activate(self.root_phys);
            }
            return;
        }

        let mut tag = self.tag.load(Ordering::Acquire);
        if tag == 0
        {
            tag = tag_allocator::claim(self);
        }
        // `claim` never returns 0 when tagging is enabled (the enablement gate
        // keeps usable tags > cpu_count, so a tag is always available). This
        // defensive full-flush is unreachable; it exists so a logic error can
        // never run a user space under tag 0 (which would mix tags across the
        // space and miss a shootdown).
        if tag == 0
        {
            debug_assert!(tag != 0, "claim returned 0 with tagging enabled");
            // SAFETY: caller's contract; root_phys is a valid root.
            unsafe {
                activate(self.root_phys);
            }
            crate::percpu::record_ctxsw_flush(false);
            return;
        }

        // SAFETY: caller's contract; this space holds `tag`, read or claimed
        // after the fence above.
        unsafe { self.load_tagged(tag) };
    }

    /// The host tests load no translation root.
    ///
    /// # Safety
    /// None: it does nothing.
    #[cfg(test)]
    #[expect(
        clippy::unused_self,
        reason = "the stub keeps the signature of the non-test method, which reads `self`"
    )]
    pub unsafe fn activate(&self) {}

    /// The host tests load no translation root.
    ///
    /// # Safety
    /// None: it does nothing.
    #[cfg(test)]
    #[expect(
        clippy::unused_self,
        reason = "the stub keeps the signature of the non-test method, which reads `self`"
    )]
    pub unsafe fn activate_if_tagged(&self) -> bool
    {
        true
    }

    /// Activate this address space on the current CPU as
    /// [`activate`](Self::activate) does, unless that would claim a tag:
    /// returns `false`, with nothing loaded, when the space's tag reads 0,
    /// because it has none or because an eviction has revoked it and is about
    /// to restore it. It never waits, so the caller may be active on the
    /// space it switches from as well.
    ///
    /// # Safety
    /// As for [`activate`](Self::activate), but for the other space.
    #[cfg(not(test))]
    pub unsafe fn activate_if_tagged(&self) -> bool
    {
        // As in `activate`: orders the active bit's store before the walks and
        // the reads.
        core::sync::atomic::fence(Ordering::SeqCst);
        if !crate::mm::tag_allocator::tagging_enabled()
        {
            // SAFETY: caller's contract; root_phys is a valid page table root.
            unsafe { crate::arch::current::paging::activate(self.root_phys) };
            return true;
        }
        let tag = self.tag.load(Ordering::Acquire);
        if tag == 0
        {
            return false;
        }
        // SAFETY: caller's contract; this space holds `tag`, read after the
        // fence above.
        unsafe { self.load_tagged(tag) };
        true
    }

    /// Load this space's root under `tag` without flushing, then flush that
    /// tag if this CPU's cached entries for it are stale.
    ///
    /// # Safety
    /// Ring 0 / S-mode, tagging enabled; this CPU is marked active on this
    /// space, and `tag` is the space's non-zero tag, read after a `SeqCst`
    /// fence that follows that mark.
    #[cfg(not(test))]
    #[inline]
    unsafe fn load_tagged(&self, tag: u16)
    {
        use crate::arch::current::paging::{activate_tagged, flush_tag};
        use crate::mm::tag_allocator;

        let tag_gen = self.tag_gen.load(Ordering::Acquire);
        let tlb_gen = self.tlb_gen.load(Ordering::Acquire);

        // Load the tagged page tables without flushing — the optimization.
        // SAFETY: tagging enabled ⇒ CR4.PCIDE set / ASID width > 0; root_phys is
        // a valid root mapping current code, stack, and the direct map.
        unsafe {
            activate_tagged(self.root_phys, tag);
        }

        // Per-CPU generation check: flush this tag iff it was reissued to a
        // different space (owner_gen mismatch) or this space accrued unmaps
        // while this CPU was switched away (synced_tlb_gen lag).
        let cpu = crate::arch::current::cpu::current_cpu() as usize;
        // SAFETY: tagging enabled ⇒ the per-CPU slab is initialised; cpu is the
        // current CPU and < cpu_count; tag < num_tags.
        let (owner_gen, synced) = unsafe { tag_allocator::tag_state(cpu, tag) };
        if owner_gen != tag_gen || synced < tlb_gen
        {
            // SAFETY: ring 0 / S-mode; tagging enabled.
            unsafe { flush_tag(tag) };
            // SAFETY: as for tag_state above: the per-CPU slab is initialised;
            // cpu is the current CPU and < cpu_count; tag < num_tags.
            unsafe { tag_allocator::set_tag_state(cpu, tag, tag_gen, tlb_gen) };
            crate::percpu::record_ctxsw_flush(false);
        }
        else
        {
            crate::percpu::record_ctxsw_flush(true);
        }
    }

    /// Mark this address space as active on a CPU.
    ///
    /// Called during context switch when switching TO this address space.
    /// Sets bit `cpu` in the `active_cpus` bitmask.
    ///
    /// # Memory Ordering
    /// Uses Release ordering: ensures all prior address space setup (page
    /// table modifications, mappings) is visible to other CPUs before marking
    /// active, so TLB shootdown sees a consistent view when it reads the set.
    pub fn mark_active_on_cpu(&self, cpu: u32)
    {
        // Release ordering ensures prior address space setup (page
        // table modifications) is visible before we mark it active for TLB
        // shootdown purposes. The set_cpu is atomic; no data race on the mask.
        self.active_cpus.set_cpu(cpu as usize, Ordering::Release);
    }

    /// Mark this address space as inactive on a CPU.
    ///
    /// Called by CPU `cpu` during context switch when switching FROM this
    /// address space, once it has loaded another root: an empty `active_cpus`
    /// lets a teardown free the root page table
    /// ([`wait_until_aspace_inactive`](crate::sched::wait_until_aspace_inactive)),
    /// so the bit must not clear while this root is still in the CPU's
    /// satp/CR3. Debug builds check that. Clears bit `cpu` in the
    /// `active_cpus` bitmask.
    ///
    /// # Memory Ordering
    /// Uses Release ordering: ensures all TLB-dependent operations complete
    /// before clearing the active bit, so concurrent shootdowns see the correct
    /// mask (a CPU remains active until it has fully switched away).
    pub fn mark_inactive_on_cpu(&self, cpu: u32)
    {
        #[cfg(not(test))]
        debug_assert!(
            // SAFETY: ring 0 / S-mode, in the context switch (see above).
            unsafe { crate::arch::current::paging::read_root_phys() } != self.root_phys,
            "mark_inactive_on_cpu: the space's root is still loaded on this CPU"
        );
        // Release ordering ensures all TLB-dependent operations
        // complete before we mark inactive, so TLB shootdowns see the correct
        // mask. The clear_cpu is atomic; no data race on the mask.
        self.active_cpus.clear_cpu(cpu as usize, Ordering::Release);
    }

    /// Whether no CPU has this address space active.
    ///
    /// # Memory Ordering
    /// Uses Acquire ordering: ensures we observe all prior `mark_inactive_on_cpu`
    /// calls from other CPUs, so an empty result means every CPU has switched
    /// away.
    pub(crate) fn inactive_everywhere(&self) -> bool
    {
        self.active_cpus.is_empty(Ordering::Acquire)
    }

    /// This space's address-space hold state.
    ///
    /// Acquire pairs with the release of [`set_hold_state`](Self::set_hold_state)
    /// and the compare-exchanges of [`swap_hold_state`](Self::swap_hold_state).
    /// A start commit reads it under the started thread's `sched_lock`, after
    /// the hold's walk set `Holding` and before it takes that same lock for the
    /// thread, so a start that the walk does not find `Ready` or `Running` reads
    /// the hold (core/kernel/docs/thread-lifecycle-and-sleep.md § Address-Space
    /// Hold).
    pub(crate) fn hold_state(&self) -> crate::sched::hold::HoldState
    {
        crate::sched::hold::HoldState::from_u8(self.hold.load(Ordering::Acquire))
    }

    /// Move the hold state from `from` to `to`; `false`, changing nothing,
    /// when it is not `from`. One hold or release of a space runs at a time.
    pub(crate) fn swap_hold_state(
        &self,
        from: crate::sched::hold::HoldState,
        to: crate::sched::hold::HoldState,
    ) -> bool
    {
        self.hold
            .compare_exchange(from as u8, to as u8, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Store the hold state `to`, ending the hold's walk (`Held`) or the
    /// release (`Free`) that the caller's [`swap_hold_state`](Self::swap_hold_state)
    /// began.
    pub(crate) fn set_hold_state(&self, to: crate::sched::hold::HoldState)
    {
        self.hold.store(to as u8, Ordering::Release);
    }

    /// Point the active-CPU set of the address space at `this` at the
    /// [`crate::cpu_mask::mask_words`] words right after it, and empty it.
    ///
    /// It takes a raw pointer, not `&mut self`: the words lie past the struct,
    /// so the pointer to them must carry the wrapper page's provenance, which a
    /// reference to the struct alone does not.
    ///
    /// # Safety
    /// `this` points to an initialised `AddressSpace` that lies in its wrapper
    /// page with nothing after it, so the page holds the words
    /// ([`ACTIVE_CPU_WORDS_FIT`]); `this` is derived from the page's own
    /// pointer, so its provenance covers the whole page; nothing else
    /// references the address space; called once, before any CPU marks the
    /// space active.
    pub(crate) unsafe fn attach_active_cpus(this: *mut Self)
    {
        // SAFETY: caller contract: one past the struct is still inside the
        // wrapper page, whose provenance `this` carries, and is the first of
        // the words reserved for this set; it is 8-byte aligned (the struct's
        // alignment and size are multiples of 8, asserted with
        // ACTIVE_CPU_WORDS_FIT).
        let after = unsafe { this.add(1) }.cast::<AtomicU64>();
        // SAFETY: caller contract: `this` is valid, so the projection stays in
        // its allocation.
        let field = unsafe { core::ptr::addr_of_mut!((*this).active_cpus) };
        // SAFETY: caller contract: the mask_words() words at `after` lie in the
        // wrapper page, 8-byte aligned (above), and belong to this set alone.
        let mask = unsafe { AtomicCpuMask::attach(after, crate::cpu_mask::mask_words()) };
        // SAFETY: caller contract: `this` is valid for writes and nothing else
        // references it.
        unsafe { field.write(mask) };
    }
}

/// The tables of an [`AddressSpace`] under its `pt_lock`, with preemption
/// disabled, for a walk that changes none of them: only an [`Edit`] can.
#[cfg(not(test))]
struct LockedTables<'a>
{
    space: &'a AddressSpace,
    tables: UserTables<'a, KernelPtPool>,
}

#[cfg(not(test))]
impl<'a> core::ops::Deref for LockedTables<'a>
{
    type Target = UserTables<'a, KernelPtPool>;

    #[inline]
    fn deref(&self) -> &Self::Target
    {
        &self.tables
    }
}

#[cfg(not(test))]
impl Drop for LockedTables<'_>
{
    #[inline]
    fn drop(&mut self)
    {
        self.space.unlock();
        self.space.leave();
    }
}

// SAFETY: root_virt is the space's live root and pt_lock the lock of its tables.
// `invalidate` returns once this CPU has flushed and each other CPU that runs the
// space has acknowledged its shootdown; one that does not run it finds the
// bumped tlb_gen when it next loads the space's tag, or, with no tags, flushes
// on that load and walks the edited entries
// (core/kernel/docs/memory-internals.md § SMP TLB Shootdown).
#[cfg(not(test))]
unsafe impl Edited for AddressSpace
{
    #[inline]
    fn enter(&self)
    {
        crate::percpu::preempt_disable();
    }

    #[inline]
    fn leave(&self)
    {
        crate::percpu::preempt_enable();
    }

    /// On the contended path, enables interrupts while spinning, so that this
    /// CPU answers the TLB shootdown of a holder that waits for it.
    #[inline]
    fn lock(&self)
    {
        // Fast path: uncontended.
        if self
            .pt_lock
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }

        // Contended path: enable interrupts while spinning so the lock
        // holder's shootdown IPI can be delivered to this CPU. Without
        // this, the holder spins forever on pending_cpus waiting for us
        // to ack, while we spin forever on pt_lock waiting for the holder.
        // Preemption is disabled by the caller, so timer_tick() will not
        // call schedule().
        //
        // SAFETY: save_and_disable_interrupts is valid at ring 0 / S-mode.
        let saved = unsafe { crate::arch::current::cpu::save_and_disable_interrupts() };
        // SAFETY: IDT / trap vector is installed; enabling interrupts is safe
        // at ring 0 / S-mode. Preemption is disabled by the caller.
        unsafe { crate::arch::current::interrupts::enable() };

        loop
        {
            while self.pt_lock.load(Ordering::Relaxed)
            {
                core::hint::spin_loop();
            }
            if self
                .pt_lock
                .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                break;
            }
        }

        // SAFETY: restoring previously saved interrupt state.
        unsafe { crate::arch::current::cpu::restore_interrupts(saved) };
    }

    #[inline]
    fn unlock(&self)
    {
        self.pt_lock.store(false, Ordering::Release);
    }

    // The release of `pt_lock` that follows publishes it to the next holder.
    #[inline]
    fn defer(&self)
    {
        self.deferring.fetch_add(1, Ordering::Relaxed);
    }

    // Release pairs with the load in `deferring`: a holder of `pt_lock` that reads
    // the count without this edit comes after its invalidation.
    #[inline]
    fn deferred_done(&self)
    {
        self.deferring.fetch_sub(1, Ordering::Release);
    }

    #[inline]
    fn deferring(&self) -> bool
    {
        self.deferring.load(Ordering::Acquire) != 0
    }

    #[inline]
    fn root(&self) -> Root<'_>
    {
        // SAFETY: root_virt is this space's root, live as long as the space, and
        // the active paging mode walks it.
        unsafe { Root::at(self.root_virt) }
    }

    #[inline]
    fn raise(&self, phys: u64) -> Result<(), ()>
    {
        crate::mm::frame_map::raise(phys)
    }

    #[inline]
    fn lower(&self, phys: u64)
    {
        crate::mm::frame_map::lower(phys);
    }

    #[inline]
    fn flush_page(&self, va: u64)
    {
        // SAFETY: ring 0 / S-mode; dropping a translation of any address is
        // sound.
        unsafe { crate::arch::current::paging::flush_page(va) };
    }

    /// The initiator's half of the shootdown protocol
    /// (core/kernel/docs/memory-internals.md § SMP TLB Shootdown). The request
    /// reads only the immutable `root_phys`, the tag and the active-CPU set, so
    /// it needs no `pt_lock`; preemption stays disabled until every CPU has
    /// answered.
    #[inline]
    fn invalidate(&self, flush: Flush, cpus: Cpus)
    {
        if crate::mm::tag_allocator::tagging_enabled()
        {
            self.tlb_gen.fetch_add(1, Ordering::Release);
        }
        // Orders the edit's PTE stores and the generation bump before the
        // active-CPU snapshot and the tag read below: the initiator side of the
        // Dekker exclusion with the fence in `activate`. With no tags the bump
        // is absent and the stores alone need it: a CPU this snapshot misses
        // must walk the edited entries after its flush on load.
        core::sync::atomic::fence(Ordering::SeqCst);
        if cpus == Cpus::All
        {
            self.flush_if_active(flush);
        }
        let remote = MaskSource::Mask(&self.active_cpus, Ordering::Acquire);
        // The tag is read without the pool lock, after the fence, and this CPU
        // need not be running the space (cross-AS edits by procmgr / memmgr), so
        // the read can race eviction. A revoked tag it carries is harmless:
        // eviction needs the space inactive everywhere, so a CPU in the snapshot
        // reactivated it under a fresh claim, which flushed that new tag and
        // walks the PTE the fence published. With tagging disabled the tag is
        // always 0. A range and a full flush carry tag 0, the untagged path.
        let (virt, pages, tag) = match flush
        {
            Flush::Leaf(va) => (va, 1, self.tag.load(Ordering::Acquire)),
            Flush::Pages { base, pages } => (base, pages as u64, 0),
            Flush::Space => (u64::MAX, 1, 0),
        };
        // SAFETY: root_phys is a valid page table root; remote names only boot CPU
        // indices, those `mark_active_on_cpu` set, and the shootdown leaves out
        // this CPU and those not online, and returns at once when no other is
        // left; preemption is disabled (`Edited`'s contract); an edit's ranges
        // are at most RANGE_FLUSH_CEILING_PAGES.
        unsafe {
            crate::mm::tlb_shootdown::shootdown_range(self.root_phys, &remote, virt, pages, tag);
        }
    }
}

/// Whether an address space's wrapper page holds, after the `AddressSpaceObject`
/// that starts it, the `AddressSpace` and its active-CPU set at the widest
/// boot, `MAX_CPUS` CPUs.
pub(crate) const ACTIVE_CPU_WORDS_FIT: bool = core::mem::size_of::<
    crate::cap::object::AddressSpaceObject,
>() + core::mem::size_of::<AddressSpace>()
    + crate::cpu_mask::MAX_MASK_WORDS * core::mem::size_of::<AtomicU64>()
    <= PAGE_SIZE
    && core::mem::align_of::<AddressSpace>() >= core::mem::align_of::<AtomicU64>()
    && core::mem::size_of::<AddressSpace>().is_multiple_of(core::mem::align_of::<AtomicU64>());

const _: () = assert!(
    ACTIVE_CPU_WORDS_FIT,
    "the AddressSpace wrapper page cannot hold the active-CPU set at MAX_CPUS"
);

#[cfg(test)]
mod active_cpu_words_tests
{
    use super::*;

    // Defect caught: an AddressSpace or wrapper object that grows until the
    // active-CPU set at the widest boot no longer fits the wrapper page, so
    // the set's words overrun the page.
    #[test]
    fn the_wrapper_page_holds_the_address_space_and_its_set_at_max_cpus()
    {
        let used = core::mem::size_of::<crate::cap::object::AddressSpaceObject>()
            + core::mem::size_of::<AddressSpace>()
            + crate::cpu_mask::words_for(crate::sched::MAX_CPUS)
                * core::mem::size_of::<AtomicU64>();
        assert!(used <= PAGE_SIZE, "{used} bytes of the wrapper page");
    }
}

#[cfg(test)]
mod thread_mem_tests
{
    use super::*;
    use crate::mm::frame_map::FrameUse;

    // Defect caught: a SYS_MEMORY_WRITE source read from device memory or
    // from a frame the direct map does not reach (the copy would read device
    // registers with interrupts masked, or an unmapped alias), or a source
    // page the caller could not read taken as readable.
    #[test]
    fn a_memory_write_source_is_readable_normal_memory_below_the_top_of_ram()
    {
        use crate::mm::paging::PageFlags;
        let ram_top = 0x1000_0000;
        let page = PAGE_SIZE as u64;
        let normal = PageFlags {
            readable: true,
            writable: false,
            executable: false,
            cache: crate::mm::paging::CacheMode::WriteBack,
        };
        assert_eq!(
            memory_write_source_check(Some(normal), 0x20_0000, ram_top),
            Ok(())
        );
        assert_eq!(
            memory_write_source_check(Some(normal), ram_top - page, ram_top),
            Ok(())
        );
        assert_eq!(
            memory_write_source_check(
                Some(PageFlags {
                    writable: true,
                    ..normal
                }),
                0x20_0000,
                ram_top
            ),
            Ok(())
        );
        assert_eq!(
            memory_write_source_check(None, 0x20_0000, ram_top),
            Err(SourceStop::Fault)
        );
        let execute_only = PageFlags {
            readable: false,
            executable: true,
            ..normal
        };
        assert_eq!(
            memory_write_source_check(Some(execute_only), 0x20_0000, ram_top),
            Err(SourceStop::Fault)
        );
        let device = PageFlags {
            cache: crate::mm::paging::CacheMode::Uncacheable,
            ..normal
        };
        assert_eq!(
            memory_write_source_check(Some(device), 0x20_0000, ram_top),
            Err(SourceStop::NotRam)
        );
        assert_eq!(
            memory_write_source_check(Some(normal), ram_top, ram_top),
            Err(SourceStop::NotRam)
        );
        assert_eq!(
            memory_write_source_check(Some(normal), !(page - 1), ram_top),
            Err(SourceStop::NotRam)
        );
    }

    // Defect caught: a kernel copy to or from the caller's own buffer that
    // went through the caller's page tables touched whatever the leaf named,
    // so a buffer laid on the caller's own device mapping had the kernel read
    // or write a page of device registers with interrupts masked; and a
    // buffer page the caller could not write taken as writable.
    #[test]
    fn a_caller_copy_takes_normal_memory_the_leaf_grants_the_access()
    {
        use crate::mm::paging::PageFlags;
        let ram_top = 0x1000_0000;
        let read_only = PageFlags {
            readable: true,
            writable: false,
            executable: false,
            cache: crate::mm::paging::CacheMode::WriteBack,
        };
        let writable = PageFlags {
            writable: true,
            ..read_only
        };
        for access in [CallerAccess::Read, CallerAccess::Write]
        {
            assert_eq!(
                caller_page_check(Some(writable), 0x20_0000, ram_top, access),
                Ok(())
            );
            assert_eq!(
                caller_page_check(None, 0x20_0000, ram_top, access),
                Err(SourceStop::Fault)
            );
            let device = PageFlags {
                cache: crate::mm::paging::CacheMode::Uncacheable,
                ..writable
            };
            assert_eq!(
                caller_page_check(Some(device), 0x20_0000, ram_top, access),
                Err(SourceStop::NotRam)
            );
            assert_eq!(
                caller_page_check(Some(writable), ram_top, ram_top, access),
                Err(SourceStop::NotRam)
            );
        }
        assert_eq!(
            caller_page_check(Some(read_only), 0x20_0000, ram_top, CallerAccess::Read),
            Ok(())
        );
        assert_eq!(
            caller_page_check(Some(read_only), 0x20_0000, ram_top, CallerAccess::Write),
            Err(SourceStop::Fault)
        );
    }

    // Defect caught: a split that loses a byte at a page boundary, gives a
    // span past its page, or misplaces it in the buffer, so a copy reads or
    // writes beyond a frame or leaves part of the range uncopied.
    #[test]
    fn page_spans_cover_the_range_once_and_stay_in_their_pages()
    {
        let page = PAGE_SIZE as u64;
        let spans: Vec<PageSpan> = page_spans(page + 10, 20).collect();
        assert_eq!(
            spans,
            [PageSpan {
                page,
                in_page: 10,
                offset: 0,
                len: 20
            }]
        );
        let spans: Vec<PageSpan> = page_spans(2 * page - 3, PAGE_SIZE).collect();
        assert_eq!(
            spans,
            [
                PageSpan {
                    page,
                    in_page: PAGE_SIZE - 3,
                    offset: 0,
                    len: 3
                },
                PageSpan {
                    page: 2 * page,
                    in_page: 0,
                    offset: 3,
                    len: PAGE_SIZE - 3
                },
            ]
        );
        let spans: Vec<PageSpan> = page_spans(3 * page, PAGE_SIZE).collect();
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].len, PAGE_SIZE);
        assert_eq!(page_spans(page, 0).count(), 0);
        // A range past the end of the address space stops at its end.
        let spans: Vec<PageSpan> = page_spans(u64::MAX - 1, 4).collect();
        assert_eq!(
            spans,
            [PageSpan {
                page: !(page - 1),
                in_page: PAGE_SIZE - 2,
                offset: 0,
                len: 1
            }]
        );
    }

    // The defects caught: a piece that crosses a 2 MiB boundary (one hold
    // over two leaf tables, a large leaf cut between two pieces), a page
    // walked twice or skipped, or a wrapping span walked at all.
    #[test]
    fn region_pieces_cover_the_span_once_on_2_mib_boundaries()
    {
        let page = PAGE_SIZE as u64;
        let piece = REGION_PIECE_BYTES;
        for (base, pages) in [
            (0x4000_0000u64, 0usize),
            (0x4000_0000, 1),
            (0x4000_0000, 512),
            (0x4000_0000, 513),
            (0x4000_0000 - page, 2),
            (0x4000_0000 + 3 * page, 3 * 512 + 7),
            (0x4000_0000 + piece - page, 1),
            (0x7F_FFE0_0000, 1024),
        ]
        {
            let pieces: Vec<(u64, usize)> = region_pieces(base, pages).collect();
            let mut next = base;
            for &(at, count) in &pieces
            {
                assert_eq!(
                    at, next,
                    "{base:#x}+{pages}: a gap or an overlap at {at:#x}"
                );
                assert!(count > 0, "{base:#x}+{pages}: an empty piece");
                let end = at + count as u64 * page;
                assert_eq!(
                    at / piece,
                    (end - 1) / piece,
                    "{base:#x}+{pages}: the piece at {at:#x} crosses a 2 MiB boundary"
                );
                next = end;
            }
            assert_eq!(
                next,
                base + pages as u64 * page,
                "{base:#x}+{pages}: not covered"
            );
            // Only the first and last pieces fall short of a whole 2 MiB.
            let whole = pieces.iter().filter(|&&(_, count)| count == 512).count();
            assert!(pieces.len() <= whole + 2, "{base:#x}+{pages}: {pieces:?}");
        }
        assert_eq!(region_pieces(!(page - 1), 2).count(), 0);
    }

    // Defect caught: a page list that misses or repeats a page, or one that
    // wraps past the end of the address space into low addresses.
    #[test]
    fn span_pages_lists_each_page_once_and_refuses_a_wrapping_span()
    {
        let page = PAGE_SIZE as u64;
        let pages: Vec<u64> = span_pages(4 * page, 3).unwrap().collect();
        assert_eq!(pages, [4 * page, 5 * page, 6 * page]);
        assert_eq!(span_pages(page, 0).unwrap().count(), 0);
        assert!(span_pages(!(page - 1), 1).is_none());
        assert!(span_pages(0, usize::MAX).is_none());
    }

    // Defect caught: a harvest bitmap whose bit order differs from the
    // documented layout (page i is bit i % 8 of byte i / 8, LSB first), so a
    // pager reads another page's accessed bit.
    #[test]
    fn harvest_bit_numbers_pages_lsb_first_from_the_range_base()
    {
        let page = PAGE_SIZE as u64;
        let base = 0x40 * page;
        assert_eq!(harvest_bit(base, base), Some((0, 1)));
        assert_eq!(harvest_bit(base, base + 7 * page), Some((0, 0x80)));
        assert_eq!(harvest_bit(base, base + 8 * page), Some((1, 1)));
        assert_eq!(harvest_bit(base, base + 4095 * page), Some((511, 0x80)));
    }

    // Defect caught: a text write that skips the flag or the shared-frame
    // check would let a debugger change another process's text through a
    // frame both map, and a check run on writable pages would refuse a
    // write to shared memory the thread could make itself.
    #[test]
    fn a_read_only_page_takes_a_write_only_with_text_and_one_mapping()
    {
        let leaf = |writable| crate::mm::paging::PageFlags {
            readable: true,
            writable,
            executable: !writable,
            cache: crate::mm::paging::CacheMode::WriteBack,
        };
        let rx = crate::mm::paging::LeafGrant {
            writable: false,
            executable: true,
        };
        let check = |writable, text, mappings: u64| {
            thread_mem_write_check(leaf(writable), rx, text, || FrameUse {
                mappings,
                shared_text: false,
            })
        };
        thread_mem_write_check(leaf(true), rx, TextWrite::Refused, || unreachable!()).unwrap();
        assert_eq!(
            check(false, TextWrite::Refused, 1),
            Err(SyscallError::InsufficientRights)
        );
        check(false, TextWrite::Permitted, 1).unwrap();
        assert_eq!(
            check(false, TextWrite::Permitted, 2),
            Err(SyscallError::InvalidState)
        );
        assert_eq!(
            check(false, TextWrite::Permitted, 0),
            Err(SyscallError::InvalidState)
        );
    }

    // Defect caught: a text write that read the mapping count alone would let
    // a holder of a process's thread patch an image object's page that only
    // that process maps now, through an Execute-bearing leaf, changing the
    // text every other instance and later mapper of the object runs.
    #[test]
    fn a_text_write_refuses_a_marked_frame_mapped_once()
    {
        let text = crate::mm::paging::PageFlags {
            readable: true,
            writable: false,
            executable: true,
            cache: crate::mm::paging::CacheMode::WriteBack,
        };
        let rx = crate::mm::paging::LeafGrant {
            writable: false,
            executable: true,
        };
        let check = |shared_text| {
            thread_mem_write_check(text, rx, TextWrite::Permitted, || FrameUse {
                mappings: 1,
                shared_text,
            })
        };
        assert_eq!(check(true), Err(SyscallError::InvalidState));
        check(false).unwrap();
    }

    // Defect caught (#869): a text write that took any read-only page mapped
    // once would let a holder of a thread's CONTROL rewrite a firmware table
    // (ACPI, the RSDP, the DTB) that its process maps through a Map-only
    // capability, though no capability grants a write to it; and one that
    // asked for write alone would refuse every breakpoint in text a process
    // loader mapped through an Execute-bearing, Write-less capability.
    #[test]
    fn a_text_write_needs_a_grant_of_write_or_execute()
    {
        use crate::mm::paging::LeafGrant;
        let read_only = crate::mm::paging::PageFlags {
            readable: true,
            writable: false,
            executable: false,
            cache: crate::mm::paging::CacheMode::WriteBack,
        };
        let check = |grant| {
            thread_mem_write_check(read_only, grant, TextWrite::Permitted, || FrameUse {
                mappings: 1,
                shared_text: false,
            })
        };
        assert_eq!(
            check(LeafGrant::default()),
            Err(SyscallError::InsufficientRights)
        );
        for grant in [
            LeafGrant {
                writable: true,
                executable: false,
            },
            LeafGrant {
                writable: false,
                executable: true,
            },
            LeafGrant {
                writable: true,
                executable: true,
            },
        ]
        {
            assert!(check(grant).is_ok(), "{grant:?}");
        }
        // The grant is read before the mapping count, as the flag is, so a
        // Map-only page mapped elsewhere too reports the missing right.
        assert_eq!(
            thread_mem_write_check(
                read_only,
                LeafGrant::default(),
                TextWrite::Permitted,
                || unreachable!()
            ),
            Err(SyscallError::InsufficientRights)
        );
        // A writable leaf needs no grant: its own rights let the thread
        // store there.
        let writable = crate::mm::paging::PageFlags {
            writable: true,
            ..read_only
        };
        thread_mem_write_check(
            writable,
            LeafGrant::default(),
            TextWrite::Refused,
            || unreachable!(),
        )
        .unwrap();
    }

    // Defect caught: a copy that took a device leaf for RAM, or a frame above
    // the top of RAM for one the direct map covers, would read or write
    // device registers through a write-back alias, or take a kernel page
    // fault on an address the direct map leaves unmapped.
    #[test]
    fn a_copy_takes_only_a_write_back_page_below_the_top_of_ram()
    {
        let page = PAGE_SIZE as u64;
        let leaf = |uncacheable: bool| crate::mm::paging::PageFlags {
            readable: true,
            writable: true,
            executable: false,
            cache: if uncacheable
            {
                crate::mm::paging::CacheMode::Uncacheable
            }
            else
            {
                crate::mm::paging::CacheMode::WriteBack
            },
        };
        let top = 16 * page;
        thread_mem_page_check(leaf(false), 15 * page, top).unwrap();
        // A write-through leaf is the persistent-store region's RAM.
        let write_through = crate::mm::paging::PageFlags {
            cache: crate::mm::paging::CacheMode::WriteThrough,
            ..leaf(false)
        };
        thread_mem_page_check(write_through, 15 * page, top).unwrap();
        assert_eq!(
            thread_mem_page_check(leaf(true), page, top),
            Err(SyscallError::InvalidAddress)
        );
        assert_eq!(
            thread_mem_page_check(leaf(false), top, top),
            Err(SyscallError::InvalidAddress)
        );
        assert_eq!(
            thread_mem_page_check(leaf(false), !(page - 1), top),
            Err(SyscallError::InvalidAddress)
        );
    }

    /// The runs a `PageRuns` over room for `capacity` runs holds after
    /// `pages` (VA, protection) are pushed in order, and whether each push was
    /// taken.
    fn runs_of(capacity: usize, pages: &[(u64, u64)]) -> (Vec<syscall::PageRun>, Vec<bool>)
    {
        let size = core::mem::size_of::<syscall::PageRun>();
        // One spare byte: a partial slot holds no run.
        let mut bytes = vec![0xA5u8; capacity * size + 1];
        let mut runs = PageRuns::new(&mut bytes);
        let taken = pages
            .iter()
            .map(|&(va, prot)| runs.push(va, prot))
            .collect();
        let count = runs.finish();
        let decoded = bytes[..count * size]
            .chunks_exact(size)
            .map(|run| {
                let word = |i: usize| u64::from_ne_bytes(run[i * 8..i * 8 + 8].try_into().unwrap());
                syscall::PageRun {
                    va: word(0),
                    pages: word(1),
                    prot: word(2),
                }
            })
            .collect();
        (decoded, taken)
    }

    fn run(va: u64, pages: u64, prot: u64) -> syscall::PageRun
    {
        syscall::PageRun { va, pages, prot }
    }

    // The defects caught: a run that swallows a gap or a protection change,
    // a contiguous page of one protection that opens a second run, or a run
    // written in another layout than `PageRun`'s.
    #[test]
    fn page_runs_join_contiguous_pages_of_one_protection()
    {
        const RW: u64 = syscall::PAGE_RUN_READ | syscall::PAGE_RUN_WRITE;
        const RX: u64 = syscall::PAGE_RUN_READ | syscall::PAGE_RUN_EXECUTE;
        let p = PAGE_SIZE as u64;
        let (runs, taken) = runs_of(
            8,
            &[
                (0x10 * p, RX),
                (0x11 * p, RX),
                (0x12 * p, RW),
                (0x14 * p, RW),
                (0x15 * p, RW),
            ],
        );
        assert!(taken.iter().all(|&t| t));
        assert_eq!(
            runs,
            [
                run(0x10 * p, 2, RX),
                run(0x12 * p, 1, RW),
                run(0x14 * p, 2, RW)
            ]
        );
    }

    // The defects caught: a full buffer that drops a page silently (the
    // caller resumes past it), or refuses one that extends the last run.
    #[test]
    fn a_full_page_run_buffer_refuses_only_a_page_needing_a_new_run()
    {
        let p = PAGE_SIZE as u64;
        let r = syscall::PAGE_RUN_READ;
        let (runs, taken) = runs_of(2, &[(p, r), (3 * p, r), (4 * p, r), (6 * p, r)]);
        assert_eq!(taken, [true, true, true, false]);
        assert_eq!(runs, [run(p, 1, r), run(3 * p, 2, r)]);
        let (runs, taken) = runs_of(0, &[(p, r)]);
        assert_eq!((runs.len(), taken), (0, vec![false]));
    }

    // The defects caught: a protection that misreads a right, or marks a page
    // the thread-memory syscalls copy as one they refuse, or the reverse.
    #[test]
    fn a_page_run_protection_follows_the_leaf_and_the_copy_check()
    {
        let page = PAGE_SIZE as u64;
        let top = 16 * page;
        let leaf = |writable, executable, uncacheable: bool| crate::mm::paging::PageFlags {
            readable: true,
            writable,
            executable,
            cache: if uncacheable
            {
                crate::mm::paging::CacheMode::Uncacheable
            }
            else
            {
                crate::mm::paging::CacheMode::WriteBack
            },
        };
        assert_eq!(
            page_run_prot(leaf(true, false, false), page, top),
            syscall::PAGE_RUN_READ | syscall::PAGE_RUN_WRITE
        );
        assert_eq!(
            page_run_prot(leaf(false, true, false), page, top),
            syscall::PAGE_RUN_READ | syscall::PAGE_RUN_EXECUTE
        );
        assert_eq!(
            page_run_prot(leaf(true, false, true), page, top),
            syscall::PAGE_RUN_READ | syscall::PAGE_RUN_WRITE | syscall::PAGE_RUN_NO_COPY
        );
        assert_eq!(
            page_run_prot(leaf(false, false, false), top, top),
            syscall::PAGE_RUN_READ | syscall::PAGE_RUN_NO_COPY
        );
        let execute_only = crate::mm::paging::PageFlags {
            readable: false,
            ..leaf(false, true, false)
        };
        assert_eq!(
            page_run_prot(execute_only, page, top),
            syscall::PAGE_RUN_EXECUTE
        );
    }
}

#[cfg(test)]
mod init_layout_tests
{
    use process_layout::{INIT_INFO_WINDOW, INIT_STACK_GUARD_WINDOW, LAYOUT_VA_CEILING};

    use super::*;

    #[test]
    fn entropy_draw_is_aligned_in_window_and_disjoint()
    {
        for pattern in [[0x00u8; 16], [0xFF; 16], [0xA5; 16], [0x5A; 16]]
        {
            let layout = init_layout_from_entropy(pattern);
            let page = PAGE_SIZE as u64;

            assert!(INIT_INFO_WINDOW.contains(layout.init_info_va));
            assert_eq!(layout.init_stack_top % page, 0);
            // The lowest guard page is the window's draw, with
            // STACK_GUARD_PAGES guard pages between it and the stack base.
            let stack_reserve = (u64::from(STACK_GUARD_PAGES) + INIT_STACK_PAGES as u64) * page;
            let guard = layout.init_stack_top - stack_reserve;
            assert!(INIT_STACK_GUARD_WINDOW.contains(guard));
            assert!(layout.init_stack_top < LAYOUT_VA_CEILING);

            // InitInfo region (INIT_INFO_MAX_PAGES) vs stack reservation
            // (the guard pages + INIT_STACK_PAGES): disjoint for every draw.
            let info_end = layout.init_info_va + init_protocol::INIT_INFO_MAX_PAGES as u64 * page;
            assert!(info_end <= guard);
        }
    }

    // Defect caught: a fallback InitInfo region that, at the protocol's page
    // ceiling, runs into the fallback stack's guard pages or down into the
    // fixed image zone.
    #[test]
    fn fallback_info_region_fits_between_the_image_zone_and_the_stack_guard()
    {
        let page = PAGE_SIZE as u64;
        let guard = DEFAULT_INIT_STACK_TOP
            - (u64::from(STACK_GUARD_PAGES) + INIT_STACK_PAGES as u64) * page;
        let info_end = DEFAULT_INIT_INFO_VA + init_protocol::INIT_INFO_MAX_PAGES as u64 * page;
        assert!(info_end <= guard);
        const { assert!(DEFAULT_INIT_INFO_VA >= process_layout::FIXED_IMAGE_ZONE_END) };
        assert_eq!(DEFAULT_INIT_INFO_VA % page, 0);
    }

    #[test]
    fn choose_init_layout_caches_first_draw()
    {
        let first = choose_init_layout();
        assert_eq!(choose_init_layout(), first);
    }
}
