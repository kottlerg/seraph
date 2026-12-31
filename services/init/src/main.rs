// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/init/src/main.rs

//! Seraph init — bootstrap service.
//!
//! First userspace process. Reads `InitInfo` from the kernel, starts procmgr
//! directly via raw syscalls, then requests procmgr to create devmgr via IPC.
//! Exits after bootstrap is complete.

#![no_std]
#![no_main]
#![expect(
    clippy::cast_possible_truncation,
    reason = "init targets 64-bit only; u64/usize conversions are lossless. u32 casts on struct \
              offsets and counts are bounded by page size"
)]

use core::panic::PanicInfo;

use ipc::stream_labels::{LEVEL_EMERGENCY, LEVEL_ERROR, LEVEL_INFO, LEVEL_WARN};

use init_protocol::{
    CapDescriptor, CapType, INIT_INFO_MAX_PAGES, INIT_PROTOCOL_VERSION, InitInfo, InitModuleName,
};

mod arch;
mod bootstrap;
mod log_levels;
pub(crate) mod logging;
mod mount;
mod service;
pub(crate) mod walk;

// ── Constants ────────────────────────────────────────────────────────────────
//
// init runs no_std with no `std::os::seraph::reserve_pages` allocator; its
// scratch and IPC-buffer VAs are picked here as private constants. They
// only need to be disjoint from each other and from the kernel-chosen InitInfo
// page and stack range — both of which live high in the lower-canonical half.

pub(crate) use syscall_abi::PAGE_SIZE;

use init_protocol::INIT_IPC_BUFFER_VA;

/// Page span a single Thread retype consumes from its source Memory cap's
/// front bump (`SystemInfoType::ThreadRetypeBytes`, whole pages: guard page,
/// kernel stack, TCB and wrapper page, extended-state save area, which the boot CPU
/// sizes, and with shadow stacks on a shadow-stack page). Sizes the retype reserve of init's
/// and the tier-1 services' bootstrap arenas. init cannot size them without it, so a failed query
/// ends init.
///
/// `run` makes the first query, through [`query_thread_retype_pages`], before
/// serial output is up, and ends init itself when it fails; every later call
/// reads the cached answer.
pub(crate) fn thread_retype_pages() -> u64
{
    let Some(pages) = query_thread_retype_pages()
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot query the Thread retype size",
        );
        syscall::thread_exit();
    };
    pages
}

/// [`thread_retype_pages`] without the log: `None` when the query fails.
/// The first successful answer is cached, since the size is fixed for the
/// boot.
fn query_thread_retype_pages() -> Option<u64>
{
    use core::sync::atomic::{AtomicU64, Ordering};
    static CACHED: AtomicU64 = AtomicU64::new(0);
    let cached = CACHED.load(Ordering::Relaxed);
    if cached != 0
    {
        return Some(cached);
    }
    let bytes = syscall::system_info(syscall_abi::SystemInfoType::ThreadRetypeBytes as u64).ok()?;
    let pages = bytes.div_ceil(PAGE_SIZE);
    CACHED.store(pages, Ordering::Relaxed);
    Some(pages)
}

/// Bytes one Endpoint retype takes from init's arena front: the kernel's
/// debit (`SystemInfoType::EndpointRetypeBytes`, which the boot's CPU count
/// sizes) rounded to its size class (`syscall_abi::retype_class_bytes`).
/// Sizes the endpoint part of init's arena reserve
/// ([`bootstrap::init_retype_reserve_pages`]); init cannot size it without
/// it, so a failed query ends init.
///
/// `run` makes the first query, through [`query_endpoint_retype_class`],
/// before serial output is up, and ends init itself when it fails; every
/// later call reads the cached answer.
pub(crate) fn endpoint_retype_class() -> u64
{
    let Some(class) = query_endpoint_retype_class()
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot query the Endpoint retype size",
        );
        syscall::thread_exit();
    };
    class
}

/// [`endpoint_retype_class`] without the log: `None` when the query fails.
/// The first successful answer is cached, since the debit is fixed for the
/// boot.
fn query_endpoint_retype_class() -> Option<u64>
{
    use core::sync::atomic::{AtomicU64, Ordering};
    static CACHED: AtomicU64 = AtomicU64::new(0);
    let cached = CACHED.load(Ordering::Relaxed);
    if cached != 0
    {
        return Some(cached);
    }
    let bytes =
        syscall::system_info(syscall_abi::SystemInfoType::EndpointRetypeBytes as u64).ok()?;
    let class = syscall_abi::retype_class_bytes(bytes);
    CACHED.store(class, Ordering::Relaxed);
    Some(class)
}

/// Pages init carves for memmgr/procmgr's `AddressSpace`, all reaching
/// the kernel: page 0 holds the wrapper, page 1 the root PT, and the
/// remaining 46 form the initial PT growth pool. Mirrors procmgr's constant,
/// including the ASLR (#39) headroom for bootstrap surfaces spread across
/// distinct 64 GiB window strides (~13 pooled pages vs ~3 clustered).
pub(crate) const ASPACE_RETYPE_PAGES: u64 = 48;

/// Pages init carves for memmgr/procmgr's `CSpace`. Each slot page holds
/// `L2_SIZE` capability slots (currently 56 slots × 72 B = 4032 B/page);
/// the kernel reserves the slab's page 0 as the wrapper page. Deeper than
/// procmgr's per-child constant, for the reason below.
///
/// Both tier-1 services are immortal and accumulate caps for the
/// system's whole lifetime (memmgr: per-allocation Memory caps;
/// procmgr: per-child aspace/cspace/thread/slab caps), so their pools
/// are seeded deep — an under-seeded pool wedges the service on pool
/// exhaustion with no one positioned to augment it. All 149 pages reach
/// the kernel: page 0 is the wrapper; of the 148 pool pages, one becomes
/// the directory page for leaves past the 128 direct ones, so 147 leaves
/// give 147 × 56 − 1 = 8231 usable slots.
pub(crate) const CSPACE_RETYPE_PAGES: u64 = 149;

/// Base for init's scratch mappings (`ProcessInfo` memory caps, ELF pages).
pub(crate) const TEMP_MAP_BASE: u64 = 0x0000_0001_0000_0000;

/// Memory cap that backs init's kernel-object retypes (endpoints; the log
/// thread also retypes from it directly).
///
/// Set once early in `run()` to init's bootstrap arena cap; carries full
/// rights (incl. `MemRights::RETYPE`). Read by every `cap_create_endpoint`
/// callsite — main.rs, service.rs. The arena's front reserve bounds the total
/// retype bump; see `bootstrap::init_retype_reserve_pages`.
pub(crate) static ENDPOINT_SLAB: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// Read the current endpoint-slab cap. Panics in debug if unset.
pub(crate) fn endpoint_slab() -> u64
{
    ENDPOINT_SLAB.load(core::sync::atomic::Ordering::Relaxed)
}

/// Replace init's full-rights endpoint cap `ep` with one carrying only
/// `rights` (no Receive right), and return it. The delete hoists the copies
/// derived from `ep`, the server's own among them, so they stay live.
fn keep_send_rights(ep: u64, rights: u64) -> u64
{
    let Ok(kept) = syscall::cap_derive(ep, rights)
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot derive a send-only copy of a server endpoint",
        );
        syscall::thread_exit();
    };
    if syscall::cap_delete(ep).is_err()
    {
        logging::log(
            LEVEL_WARN,
            "cannot delete a server endpoint's full-rights cap",
        );
    }
    kept
}

// ── Thread start ─────────────────────────────────────────────────────────────

/// Start `thread_cap`, retrying while the start returns `Interrupted`: init
/// itself was stopped while the start waited for the target to settle, so
/// nothing was started and a retry is safe.
///
/// # Errors
/// Returns the first error other than `Interrupted`, as `syscall::thread_start`
/// reports it.
pub(crate) fn start_thread(thread_cap: u64) -> Result<(), i64>
{
    loop
    {
        match syscall::thread_start(thread_cap)
        {
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 =>
            {}
            other => return other,
        }
    }
}

// ── Bootstrap rounds ─────────────────────────────────────────────────────────

/// A child init serves bootstrap rounds to: the name its death is logged
/// under, the badge its requests carry, and the cap on its main thread, whose
/// state shows its death.
#[derive(Clone, Copy)]
pub(crate) struct BootChild
{
    pub(crate) name: &'static [u8],
    pub(crate) badge: u64,
    pub(crate) thread: u64,
}

/// A bootstrap round failed with its child alive.
#[derive(Debug)]
pub(crate) struct RoundRefused;

/// Serve `child` one bootstrap round on `bootstrap_ep` through
/// `ipc::bootstrap::serve_round_watched`, reading the child's main thread
/// (`ipc::bootstrap::thread_cap_death`) each time the wait for its request
/// passes `ipc::bootstrap::WATCH_POLL_MS`. A child that dies before the round
/// reaches it is system death before svcmgr's handover, init's logged halt
/// ([`bootstrap_death`]), so the call does not return then.
///
/// # Safety
/// `ipc_buf` must be init's registered IPC buffer.
///
/// # Errors
/// [`RoundRefused`] when the round fails with the child alive
/// (`ipc::bootstrap::ServeFailure::Refused`).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`done` is the round's done flag, which the reply encodes for the child"
)]
pub(crate) unsafe fn serve_child(
    bootstrap_ep: u64,
    child: &BootChild,
    ipc_buf: *mut u64,
    done: bool,
    caps: &[u64],
    data: &[u64],
) -> Result<(), RoundRefused>
{
    // SAFETY: the caller's contract: `ipc_buf` is init's registered IPC buffer.
    let served = unsafe {
        ipc::bootstrap::serve_round_watched(
            bootstrap_ep,
            child.badge,
            ipc_buf,
            done,
            caps,
            data,
            ipc::bootstrap::WATCH_POLL_MS,
            || ipc::bootstrap::thread_cap_death(child.thread),
        )
    };
    match served
    {
        Ok(()) => Ok(()),
        Err(ipc::bootstrap::ServeFailure::Refused) => Err(RoundRefused),
        Err(ipc::bootstrap::ServeFailure::ChildDied(reason)) => bootstrap_death(child.name, reason),
    }
}

/// System death before svcmgr's handover (docs/supervision.md § Core Set and
/// System Death): `name`, a child init was serving its bootstrap, died with
/// exit reason `reason`. init logs the FATAL line, serves nothing more, and
/// its main thread exits, a logged halt with no power-off; init-logd keeps
/// serving the master log endpoint, so the line reaches the console.
pub(crate) fn bootstrap_death(name: &[u8], reason: u64) -> !
{
    // A module name is ASCII; one that is not UTF-8 shows as `?`.
    let name = core::str::from_utf8(name).unwrap_or("?");
    logging::log_fmt(
        LEVEL_EMERGENCY,
        format_args!("FATAL: {name} died in bootstrap, exit reason {reason:#x}"),
    );
    syscall::thread_exit();
}

// ── Cap descriptor helpers ───────────────────────────────────────────────────

/// The `CapDescriptor` array the kernel wrote into the `InitInfo` region.
pub(crate) fn descriptors(info: &InitInfo) -> &[CapDescriptor]
{
    // SAFETY: the kernel writes `cap_descriptor_count` valid descriptors at
    // `cap_descriptors_offset` of the region.
    unsafe {
        region_slice(
            info,
            info.cap_descriptors_offset as usize,
            info.cap_descriptor_count as usize,
        )
    }
}

/// The boot-module name table the kernel wrote into the `InitInfo` region,
/// one entry per boot module, right after the header.
pub(crate) fn module_names(info: &InitInfo) -> &[InitModuleName]
{
    let count = (info.module_name_count as usize).min(init_protocol::INIT_MAX_NAMED_MODULES);
    // SAFETY: the kernel writes `module_name_count` valid entries at
    // `MODULE_NAMES_OFFSET` of the region.
    unsafe { region_slice(info, init_protocol::MODULE_NAMES_OFFSET, count) }
}

/// The `count` values of `T` at byte `offset` of the `InitInfo` region
/// `info` heads, or none when they would end past the region's mapped pages.
///
/// # Safety
/// When they end within the region, the `count` values at `offset` must be
/// valid `T`s the kernel wrote there, at an offset aligned for `T`.
unsafe fn region_slice<T>(info: &InitInfo, offset: usize, count: usize) -> &[T]
{
    // The region is the `init_info_memory_count` pages the kernel mapped, at
    // most INIT_INFO_MAX_PAGES (kernel-enforced).
    let pages = (info.init_info_memory_count as usize).min(INIT_INFO_MAX_PAGES);
    // `pages` is at most `INIT_INFO_MAX_PAGES`, so the product cannot overflow.
    let max_bytes = pages.saturating_mul(PAGE_SIZE as usize);
    let Some(end) = count
        .checked_mul(core::mem::size_of::<T>())
        .and_then(|table_bytes| offset.checked_add(table_bytes))
    else
    {
        return &[];
    };
    if count == 0 || end > max_bytes
    {
        return &[];
    }

    // The kernel maps the `InitInfo` region contiguously; the header lives at
    // the start and `offset` indexes into the same region. Take the page
    // address as a bare integer via `.addr()` (no provenance) and rebuild the
    // pointer with `with_exposed_provenance` so the slice is not bounded by
    // the narrower `&InitInfo` provenance — the name table and the
    // descriptors may span pages beyond the first one, and a pointer derived
    // from the header's allocation would let the optimiser assume
    // out-of-bounds reads.
    let Some(base_addr) = core::ptr::from_ref::<InitInfo>(info)
        .addr()
        .checked_add(offset)
    else
    {
        return &[];
    };
    let ptr = core::ptr::with_exposed_provenance::<T>(base_addr);
    // SAFETY: `count * size_of::<T>()` bytes from `offset` lie within the
    // pages the kernel mapped (checked above), and hold valid, aligned `T`s
    // (caller contract). The exposed-provenance pointer carries provenance
    // broad enough to cover that span.
    unsafe { core::slice::from_raw_parts(ptr, count) }
}

/// The names of the boot modules init looks up: each module is named by the
/// install path its signature names (docs/signing.md § Signed Attributes).
pub(crate) mod module_name
{
    pub const MEMMGR: &[u8] = b"/system/services/memmgr";
    pub const PROCMGR: &[u8] = b"/system/services/procmgr";
    pub const DEVMGR: &[u8] = b"/system/services/devmgr";
    pub const VFSD: &[u8] = b"/system/services/vfsd";
    pub const FATFS: &[u8] = b"/system/services/fs/fatfs";
}

/// A map-only derivation of the `trust-store` boot module's cap and the
/// store's length in bytes, for procmgr's bootstrap round; `None`, logged,
/// when init holds no such module or cannot derive the cap. procmgr, which
/// then receives none, stops (docs/signing.md § Trust Store).
fn trust_store_for_procmgr(info: &InitInfo) -> Option<(u64, u64)>
{
    let Some(slot) = find_module_by_name(info, boot_protocol::TRUST_STORE_MODULE)
    else
    {
        logging::log(LEVEL_ERROR, "no trust-store boot module");
        return None;
    };
    let len = bootstrap::descriptor_for(info, slot).map(|d| d.aux1)?;
    let Ok(cap) = syscall::cap_derive(slot, syscall::RIGHTS_MEM_MAP)
    else
    {
        logging::log(LEVEL_ERROR, "trust-store cap derive failed");
        return None;
    };
    Some((cap, len))
}

/// Locate a boot-module `Memory` capability by the name the kernel
/// published in the region's name table ([`module_names`]).
///
/// Returns the table entry's `CSpace` slot index, or `None` if no
/// entry carries the requested name. This is init's only module-cap
/// lookup; modules are addressed by name through the table.
pub(crate) fn find_module_by_name(info: &InitInfo, name: &[u8]) -> Option<u64>
{
    init_protocol::find_module_slot(module_names(info), name)
}

pub(crate) fn find_cap_by_type(info: &InitInfo, wanted: CapType) -> Option<u64>
{
    descriptors(info)
        .iter()
        .find(|d| d.cap_type == wanted)
        .map(|d| d.slot)
}

// ── Simple memory-cap allocator ──────────────────────────────────────────────────

/// Upper bound on Memory caps `advance_cap` can abandon with pages still free,
/// and on the usable-RAM caps `MemoryAlloc` walks: the most `CapDescriptor`s
/// an `InitInfo` region can hold at the protocol's page ceiling.
/// `advance_cap` records at most one orphan per cap it moves to, and every
/// usable-RAM cap has a descriptor, so the orphans never outnumber
/// `InitInfo.memory_count` and the table holds them on any firmware map the
/// kernel can describe. The table lives in init's BSS (64 KiB, sized before
/// init can allocate), whose pages memmgr's pool takes at init's reap.
const MAX_ORPHAN_MEMORY_CAPS: usize =
    INIT_INFO_MAX_PAGES * PAGE_SIZE as usize / core::mem::size_of::<CapDescriptor>();

/// Storage for `MemoryAlloc`'s orphan table: too large for init's 16 KiB
/// stack, so it sits in BSS. `run` takes the one reference to it.
static mut ORPHAN_SLOTS: [u64; MAX_ORPHAN_MEMORY_CAPS] = [0; MAX_ORPHAN_MEMORY_CAPS];

/// Bump allocator over init's memory-cap pool.
///
/// Splits page-sized memory caps from the first available memory-cap pool entry
/// using `memory_split`. When a memory cap is exhausted, moves to the next.
pub(crate) struct MemoryAlloc
{
    /// Current memory cap being split (covers remaining unallocated region).
    current: u64,
    /// Remaining size in bytes of current memory cap.
    remaining: u64,
    /// Index into the memory-cap range for the next memory cap to use.
    pub(crate) next_idx: u64,
    /// [`InitInfo`] fields copied out for reference; `memory_count` is
    /// clamped to [`MAX_ORPHAN_MEMORY_CAPS`], which bounds the orphan count.
    memory_base: u64,
    memory_count: u64,
    /// Free Memory caps `advance_cap` moved off while they still held pages —
    /// `memory_split` remainders (no `InitInfo` descriptor) and whole memory caps
    /// too small for a pending multi-page request, both below the reap floor.
    /// Nothing else can reach them, so they are streamed to memmgr's pool at
    /// reap via [`orphan_memory_caps`].
    orphan_slots: &'static mut [u64; MAX_ORPHAN_MEMORY_CAPS],
    orphan_count: usize,
}

impl MemoryAlloc
{
    /// An allocator over `info`'s usable-RAM caps, recording its orphans in
    /// `orphan_slots`. A `memory_count` past [`MAX_ORPHAN_MEMORY_CAPS`] (which
    /// the kernel's `InitInfo` bound already excludes) is clamped: the caps
    /// past it are not carved from, and reach memmgr with the rest of the
    /// unconsumed tail.
    fn new(info: &InitInfo, orphan_slots: &'static mut [u64; MAX_ORPHAN_MEMORY_CAPS]) -> Self
    {
        let max = MAX_ORPHAN_MEMORY_CAPS as u64;
        Self {
            current: 0,
            remaining: 0,
            next_idx: 0,
            memory_base: info.memory_base,
            memory_count: info.memory_count.min(max),
            orphan_slots,
            orphan_count: 0,
        }
    }

    /// Free Memory caps abandoned during allocation, to be donated to memmgr at
    /// reap so every page of RAM reaches the pool.
    pub(crate) fn orphan_memory_caps(&self) -> &[u64]
    {
        // `record_orphan` keeps `orphan_count` within the table.
        self.orphan_slots
            .get(..self.orphan_count)
            .unwrap_or_default()
    }

    /// Record a Memory cap `advance_cap` is moving off while it still holds at
    /// least one free page. The table cannot overflow: `advance_cap` records
    /// at most one orphan per index it consumes, and the indices stop at the
    /// clamped `memory_count`. The assert guards that invariant, since a cap
    /// dropped from the table would stay in init's `CSpace` until the reap
    /// frees that `CSpace`, then free into the sealed post-handoff buddy
    /// instead of reaching memmgr's pool.
    fn record_orphan(&mut self, slot: u64)
    {
        assert!(
            self.orphan_count < MAX_ORPHAN_MEMORY_CAPS,
            "init: MemoryAlloc orphan table overflow"
        );
        if let Some(entry) = self.orphan_slots.get_mut(self.orphan_count)
        {
            *entry = slot;
            // `orphan_count` indexed an entry, so it is below the table length.
            self.orphan_count = self.orphan_count.saturating_add(1);
        }
    }

    /// Advance `self.current` to the next memory-pool Memory cap and read its
    /// size into `self.remaining`. Returns `false` when the pool is exhausted.
    fn advance_cap(&mut self) -> bool
    {
        if self.next_idx >= self.memory_count
        {
            return false;
        }
        // The memory cap we are leaving still holds `remaining` free bytes (it was
        // too small for the pending multi-page request, or skipped whole).
        // It is a free Memory cap below the reap floor that nothing else
        // donates — record it so reap forwards it to memmgr's pool.
        if self.remaining >= PAGE_SIZE
        {
            self.record_orphan(self.current);
        }
        // `next_idx` is below the clamped `memory_count`, a slot index within the `CSpace`.
        self.current = self.memory_base.saturating_add(self.next_idx);
        self.next_idx = self.next_idx.saturating_add(1);
        // cap_info on a live Memory cap slot returns the cap's current size; we
        // track it locally and decrement on each split/take so subsequent
        // `alloc_pages` requests correctly detect when this cap is too
        // small and advance to the next.
        self.remaining =
            syscall::cap_info(self.current, syscall::CAP_INFO_MEMORY_SIZE).unwrap_or(0);
        true
    }

    /// Allocate a single 4 KiB page. Returns the Memory cap slot index.
    pub(crate) fn alloc_page(&mut self) -> Option<u64>
    {
        while self.remaining < PAGE_SIZE
        {
            if !self.advance_cap()
            {
                return None;
            }
        }

        if self.remaining == PAGE_SIZE
        {
            // Exactly one page left — use the cap directly. (memory_split
            // refuses size-equal splits; the kernel requires both halves to
            // be at least one page.)
            self.remaining = 0;
            Some(self.current)
        }
        else
        {
            // Option-D memory_split: `self.current` shrinks in place to one
            // page; the returned slot is the new tail covering the remainder.
            // The original slot becomes the page handed out to the caller;
            // continue from the tail.
            let rest_cap = syscall::memory_split(self.current, PAGE_SIZE).ok()?;
            let page_cap = self.current;
            self.current = rest_cap;
            // `remaining` exceeds `PAGE_SIZE` in this branch.
            self.remaining = self.remaining.saturating_sub(PAGE_SIZE);
            Some(page_cap)
        }
    }

    /// Allocate a page, map it writable at `va` in `aspace`, zero it, and
    /// return the memory cap.
    ///
    /// # Safety
    /// `aspace` must be init's own address space (the zeroing writes through
    /// `va` here), and the page at `va` must be unmapped and hold no Rust
    /// object or registered IPC page.
    pub(crate) unsafe fn alloc_zero_page(&mut self, aspace: u64, va: u64) -> Option<u64>
    {
        let cap = self.alloc_page()?;
        // SAFETY: the caller's contract: `va` is an unmapped page of init's
        // own address space with nothing in it.
        unsafe { syscall::mem_map(cap, aspace, va, 0, 1, syscall::MAP_WRITABLE) }.ok()?;
        // SAFETY: va is mapped writable and covers one page.
        unsafe {
            core::ptr::write_bytes(va as *mut u8, 0, PAGE_SIZE as usize);
        }
        Some(cap)
    }

    /// Carve `pages` contiguous pages off the front of the current cap and
    /// return a single Memory cap covering the whole range. Used when a
    /// caller needs a multi-page region (e.g. a Thread-retype slab).
    pub(crate) fn alloc_pages(&mut self, pages: u64) -> Option<u64>
    {
        if pages == 0
        {
            return None;
        }
        let need = pages.checked_mul(PAGE_SIZE)?;
        // Bootstrap is single-threaded; the simplest correct behaviour is
        // to scan forward to the first cap large enough for the request.
        // Memory caps skipped here (the current leftover, or whole memory caps too
        // small) are recorded as orphans by `advance_cap` and donated to
        // memmgr's pool at reap, so no free RAM is lost.
        while self.remaining < need
        {
            if !self.advance_cap()
            {
                return None;
            }
        }

        if self.remaining == need
        {
            self.remaining = 0;
            return Some(self.current);
        }

        // Option-D memory_split: `self.current` shrinks in place to `need`
        // bytes; returned slot is the new tail covering the remainder.
        let rest_cap = syscall::memory_split(self.current, need).ok()?;
        let slab_cap = self.current;
        self.current = rest_cap;
        // `remaining` exceeds `need` here.
        self.remaining = self.remaining.saturating_sub(need);
        Some(slab_cap)
    }
}

// ── Entry point ──────────────────────────────────────────────────────────────

#[unsafe(no_mangle)]
pub extern "C" fn _start(info_ptr: u64) -> !
{
    run(info_ptr)
}

#[expect(
    clippy::too_many_lines,
    reason = "init's top-level run() orchestrates the three boot phases — bootstrap (map IPC \
              buffer, create endpoints, bring up procmgr, devmgr, vfsd), mount root plus \
              config-driven mounts, then svcmgr handover. Each phase dozens of let-bindings that \
              hold in-flight caps (endpoint_cap, log_ep, devmgr_registry_ep, vfsd_service_ep, ipc, \
              etc.) that later phases consume. Splitting means either threading all those caps \
              through 6+ helper arguments (just trades too_many_lines for too_many_arguments) or \
              building a mutable BootCtx whose lifetime equals run()'s own, which adds a type for \
              no behavioural gain. The body is already factored through \
              service::create_*_with_caps / service::phase3_svcmgr_handover for the \
              subsystem-specific work; what remains is the fixed orchestration sequence"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "no single large local: the estimate sums the many small cap and slot locals of \
              init's startup sequence (`thread_caps`, `mm_boot_data`, the endpoint caps) and the \
              `Option` temporaries of its steps, and the compiled frame is under 2 KiB; on init's \
              16 KiB stack"
)]
fn run(info_ptr: u64) -> !
{
    // SAFETY: the kernel maps InitInfo at the kernel-chosen VA delivered in
    // info_ptr, which is page-aligned.
    let info: &InitInfo = unsafe { &*(info_ptr as *const InitInfo) };

    if info.version != INIT_PROTOCOL_VERSION
    {
        // Cannot proceed on version mismatch.
        syscall::thread_exit();
    }

    // SAFETY: `run` executes once, on init's main thread, and nothing else
    // names ORPHAN_SLOTS, so this is the only reference to it.
    let orphan_slots = unsafe { &mut *core::ptr::addr_of_mut!(ORPHAN_SLOTS) };
    let mut alloc = MemoryAlloc::new(info, orphan_slots);

    // Carve init's own bootstrap arena: one contiguous Memory cap backing every
    // page init allocates for itself. Its front reserve absorbs init's own
    // `CSpace` fund and its endpoint and log-thread retypes; its backing region
    // is offset-mapped as init's IPC buffer, the log-thread stack, and the
    // log-thread IPC buffer. The whole arena is forwarded to memmgr as an
    // in-use run at `finalize_memmgr`, so init's own backing is accounted in
    // memmgr's pool and — pinned by memmgr's copy — never frees into the
    // post-handoff buddy when init reaps. Mirrors the memmgr/procmgr arenas.
    //
    // The carve and the fund come before serial output: the carve's split is
    // the one body init's `CSpace` backs from the kernel's seed, and the fund
    // pays for every later body and port-binding table, the serial port's
    // binding on x86-64 among them (`bootstrap::fund_own_cspace`). Nothing
    // before `serial_init` logs: the Thread and Endpoint retype sizes the
    // reserve needs are queried without the log, and a failure is reported once
    // serial is up.
    let backing_pages = 1 + logging::LOG_THREAD_STACK_PAGES + 1;
    let thread_known = query_thread_retype_pages().is_some();
    let endpoint_known = query_endpoint_retype_class().is_some();
    let init_arena = if thread_known && endpoint_known
    {
        bootstrap::BootArena::carve_reserve(
            &mut alloc,
            info.aspace_cap,
            bootstrap::init_retype_reserve_pages(info),
            backing_pages,
        )
    }
    else
    {
        None
    };
    let funded = init_arena
        .as_ref()
        .map(|arena| bootstrap::fund_own_cspace(info, arena.cap));

    // Set up serial output (FATAL pre-IPC errors fall back to this).
    arch::current::serial_init(info, info.thread_cap);

    if !thread_known
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot query the Thread retype size",
        );
        syscall::thread_exit();
    }
    if !endpoint_known
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot query the Endpoint retype size",
        );
        syscall::thread_exit();
    }
    let Some(mut init_arena) = init_arena
    else
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: cannot carve init bootstrap arena");
        syscall::thread_exit();
    };
    if let Some(Err(err)) = funded
    {
        logging::log_fmt(
            LEVEL_EMERGENCY,
            format_args!("FATAL: cannot fund init's own CSpace, err={err}"),
        );
        syscall::thread_exit();
    }
    // Every `cap_create_endpoint` retypes from the arena front.
    ENDPOINT_SLAB.store(init_arena.cap, core::sync::atomic::Ordering::Relaxed);

    // Offset-map init's IPC buffer from the arena (zeroed by `place_page`), at
    // the address the kernel created this thread with.
    // SAFETY: INIT_IPC_BUFFER_VA is a fixed page the init protocol keeps for
    // the main thread (below the kernel-chosen windows of `process-layout`),
    // which only this once-run step maps. No Rust object lives in it, and init
    // reaches it only through the raw `ipc_buf` pointer.
    let placed = unsafe {
        init_arena.place_page(
            info.aspace_cap,
            INIT_IPC_BUFFER_VA,
            syscall::MAP_WRITABLE,
            |_| {},
        )
    };
    if placed.is_none()
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: cannot place IPC buffer page");
        syscall::thread_exit();
    }

    // ── Create endpoints ─────────────────────────────────────────────────────
    //
    // The four endpoints below and the log thread's two and wait set are
    // retyped before that thread, and init's arena reserve counts them
    // (`bootstrap::INIT_ENDPOINTS_BEFORE_LOG_THREAD`).

    let Ok(init_bootstrap_ep) = syscall::cap_create_endpoint(endpoint_slab())
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot create init bootstrap endpoint",
        );
        syscall::thread_exit();
    };
    let Ok(procmgr_service_ep) = syscall::cap_create_endpoint(endpoint_slab())
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot create procmgr service endpoint",
        );
        syscall::thread_exit();
    };
    let Ok(memmgr_service_ep) = syscall::cap_create_endpoint(endpoint_slab())
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot create memmgr service endpoint",
        );
        syscall::thread_exit();
    };

    // svcmgr's service endpoint backs the system-wide service registry
    // (PUBLISH_ENDPOINT / QUERY_ENDPOINT). Created here, before
    // bootstrap_procmgr, so procmgr can receive an un-badged SEND on
    // it in its bootstrap round. The RECV side is handed to svcmgr
    // in phase 3 when init launches the binary; the same endpoint
    // object backs both the early per-child query caps and svcmgr's
    // future event loop.
    let Ok(svcmgr_service_ep) = syscall::cap_create_endpoint(endpoint_slab())
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot create svcmgr service endpoint",
        );
        syscall::thread_exit();
    };

    // Create the log endpoint. Init holds the full-rights cap; procmgr
    // receives a SEND copy in its bootstrap round and `cap_copy`s it
    // and uses as the source for per-child `cap_derive_badge` to seed
    // `ProcessInfo.log_send_cap`. Spawn the log
    // thread as soon as its prerequisites (allocator, IPC buffer,
    // log_ep) are satisfied so init's own subsequent log lines ride IPC
    // through the mediator instead of direct serial.
    //
    // Real `logd` (svcmgr-launched post-handover from the reserved log-sink
    // sources init endows) takes over the receive side via the
    // `log_labels::HANDOVER_PULL` exchange — see
    // `services/logd/docs/handover-protocol.md`. The same kernel endpoint
    // object is reused, so every existing badged SEND cap survives the
    // handover unchanged.
    // The exchange has an endpoint of its own, created here too.
    let log_endpoints = logging::create_endpoints();
    let log_ep = log_endpoints.log;

    // Log thread cap retained so init's reap-handoff
    // (`procmgr.REGISTER_INIT_TEARDOWN`) can include it: procmgr binds a
    // death-EQ on both init threads and reclaims the init-logd TCB once init
    // is threadless (init-logd outlives main until real-logd's handover).
    let ioport_cap = find_cap_by_type(info, init_protocol::CapType::IoPort).unwrap_or(0);
    let kernel_log_cap = find_cap_by_type(info, init_protocol::CapType::KernelLog).unwrap_or(0);
    // SAFETY: `run` executes once, on init's main thread, and this is its only
    // `spawn_log_thread` call.
    let init_logd_thread_cap = unsafe {
        logging::spawn_log_thread(
            info,
            &mut init_arena,
            &log_endpoints,
            ioport_cap,
            kernel_log_cap,
        )
    };

    // Badged SEND on the log endpoint for init's own `log()` lines so
    // they appear under `[init]`. `LOG_BADGE_INIT` (= 1) is reserved
    // for init in the log endpoint's badge space.
    let Ok(init_log_send) = syscall::cap_derive_badge(
        log_ep,
        syscall::RIGHTS_EP_SEND,
        ipc::log_badges::LOG_BADGE_INIT,
    )
    else
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: cannot derive badged log SEND");
        syscall::thread_exit();
    };
    // INIT_IPC_BUFFER_VA is this thread's IPC buffer, placed above, page-aligned.
    let ipc_buf = INIT_IPC_BUFFER_VA as *mut u64;
    logging::set_ipc_logging(init_log_send, ipc_buf);

    // Derive from init's full-range root SchedControl the baseline band the
    // spawn chain distributes ([PRIORITY_MIN, sched_policy::BASELINE_PRIORITY_MAX]).
    // The root, the only cap over the levels above it, stays in init's CSpace,
    // whose teardown by the reap releases it (`docs/process-lifecycle.md`
    // § Init reap), so no spawned process can ever reach them. Both memmgr
    // and procmgr get a baseline copy; procmgr also uses it as the fan-out
    // source for every process it creates.
    let Ok(baseline_sched) = syscall::cap_derive_range(
        info.sched_control_cap,
        syscall::RIGHTS_ALL,
        0,
        ipc::sched_policy::levels_up_to(ipc::sched_policy::BASELINE_PRIORITY_MAX),
    )
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot derive the baseline SchedControl",
        );
        syscall::thread_exit();
    };

    // The levels the log-level configuration boot module sets for the services init
    // spawns (`log_levels`), read before the bootstrap loads reuse the
    // scratch span.
    // SAFETY: nothing has mapped TEMP_MAP_BASE yet, and no Rust object of
    // init lies there.
    let levels = unsafe { log_levels::read(info) };

    // ── Bootstrap memmgr (raw ELF load; first half of remaining memory caps) ──────

    if find_module_by_name(info, module_name::MEMMGR).is_none()
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: memmgr boot module missing from bundle",
        );
        syscall::thread_exit();
    }

    // Memmgr's setup phase: kernel objects, ELF load, PI page, stack/IPC
    // mappings, creator + procmgr SEND caps. Memory-cap delegation and
    // thread_start are deferred to `finalize_memmgr` so procmgr's setup
    // can still draw from init's memory-cap pool.
    let Some(mm) = bootstrap::bootstrap_memmgr(
        info,
        &mut alloc,
        init_bootstrap_ep,
        memmgr_service_ep,
        baseline_sched,
    )
    else
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: failed to bootstrap memmgr");
        syscall::thread_exit();
    };

    // Procmgr's setup phase: same shape; thread is configured but not
    // yet started.
    let Some(pm) = bootstrap::bootstrap_procmgr(
        info,
        &mut alloc,
        init_bootstrap_ep,
        procmgr_service_ep,
        log_ep,
        svcmgr_service_ep,
        mm.procmgr_send_cap,
        baseline_sched,
        levels.get(init_log_levels::Service::Procmgr),
    )
    else
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: failed to bootstrap procmgr");
        syscall::thread_exit();
    };

    // The page that carries devmgr's, vfsd's and svcmgr's names and levels
    // into their create requests, allocated while init's pool is still init's.
    let spawn_env = log_levels::SpawnEnv::new(levels, &mut alloc);

    // Now every alloc-from-init's-pool consumer has run. Reserve one
    // page for the memmgr phys-table (written below; sent in caps[1] of
    // memmgr's bootstrap reply), then delegate all remaining RAM memory caps
    // to memmgr and start memmgr's thread. Memmgr ingests its pool and
    // enters the dispatch loop before procmgr starts (procmgr's std
    // `_start` calls `heap_bootstrap` which calls memmgr's
    // `REQUEST_MEMORY_CAPS`, so memmgr must be live first).
    // SAFETY: `info.aspace_cap` is init's own address space, and
    // TEMP_MAP_BASE starts init's scratch region, unmapped again once the
    // memmgr and procmgr module loads finished above.
    let Some(phys_table_memory) =
        (unsafe { alloc.alloc_zero_page(info.aspace_cap, TEMP_MAP_BASE) })
    else
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: phys-table page alloc failed");
        syscall::thread_exit();
    };
    // The read-only cap memmgr reads the page through is derived before
    // `finalize_memmgr` moves the page's own cap into memmgr's `CSpace`;
    // it stays here, a child of memmgr's slot, for the bootstrap round.
    let Ok(phys_table_ro_cap) = syscall::cap_derive(phys_table_memory, syscall::RIGHTS_MEM_MAP)
    else
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: phys-table RO derive failed");
        syscall::thread_exit();
    };
    let Some(mm_final) = bootstrap::finalize_memmgr(
        info,
        &mut alloc,
        &mm,
        pm.arena_cap,
        init_arena.cap,
        phys_table_memory,
    )
    else
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: finalize_memmgr failed");
        syscall::thread_exit();
    };

    // Populate the phys-table page: the kernel's immutable RAM-accounting
    // facts and the in-use bootstrap arenas. The page is mapped writable at
    // TEMP_MAP_BASE (the mapping outlives the move of its cap); memmgr reads
    // it back via the RO cap derived above. See
    // `bootstrap::write_memmgr_aux_memory`.
    // TEMP_MAP_BASE is mapped writable, one page, page-aligned.
    let phys_dst = TEMP_MAP_BASE as *mut u64;
    // SAFETY: phys_dst points at the one mapped 4 KiB page.
    unsafe { bootstrap::write_memmgr_aux_memory(phys_dst, info, &mm_final) };
    // SAFETY: the phys-table scratch page, written above only through the raw
    // `phys_dst` pointer; no Rust reference into it is live.
    let _ = unsafe { syscall::mem_unmap(info.aspace_cap, TEMP_MAP_BASE, 1) };

    // Serve memmgr's bootstrap round.
    //
    // Caps: [0] memmgr's own service endpoint (RECV).
    //       [1] read-only Memory cap covering the phys-table page; memmgr
    //           reads the RAM facts and in-use arenas from it, then drops
    //           the cap.
    // Data: [memory_base, memory_count, procmgr_badge] (`ipc::memmgr_bootstrap`).
    let Ok(mm_service_cap_for_mm) = syscall::cap_derive(memmgr_service_ep, syscall::RIGHTS_ALL)
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot derive memmgr service cap for bootstrap",
        );
        syscall::thread_exit();
    };
    let mm_boot_data = [
        mm_final.mm_memory_base,
        mm_final.mm_memory_count,
        mm.procmgr_badge,
    ];
    let memmgr_child = BootChild {
        name: b"memmgr",
        badge: mm.bootstrap_badge,
        thread: mm.mm_thread,
    };
    // SAFETY: ipc_buf is the registered IPC buffer page.
    if unsafe {
        serve_child(
            init_bootstrap_ep,
            &memmgr_child,
            ipc_buf,
            true,
            &[mm_service_cap_for_mm, phys_table_ro_cap],
            &mm_boot_data,
        )
    }
    .is_err()
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: memmgr bootstrap serve failed");
        syscall::thread_exit();
    }

    // Init retains every boot-module source Memory cap (its own self-loaded
    // memmgr/procmgr ELFs plus the devmgr/vfsd/driver modules) as the sole
    // owner of each `MemoryObject`; all of them donate to memmgr's pool on the
    // single reap-handoff route once every loader has copied the ELF.

    // Memmgr is now ingesting; start procmgr.
    if bootstrap::start_procmgr(&pm).is_err()
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: cannot start procmgr");
        syscall::thread_exit();
    }
    logging::log(LEVEL_INFO, "procmgr started");

    // ── Create remaining endpoints ───────────────────────────────────────────
    //
    // devmgr's registry endpoint and vfsd's service endpoint here, and svcmgr's
    // bootstrap endpoint (service.rs), are retyped after the log thread's, and
    // init's arena reserve counts them
    // (`bootstrap::INIT_ENDPOINTS_AFTER_LOG_THREAD`). devmgr's is made before
    // procmgr's bootstrap, which hands procmgr a SEND on it.

    let Ok(devmgr_registry_ep) = syscall::cap_create_endpoint(endpoint_slab())
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot create devmgr registry endpoint",
        );
        syscall::thread_exit();
    };

    // Serve procmgr's bootstrap rounds: four caps fill the first.
    //
    // Round 1 caps:
    //   [0] procmgr's own service endpoint (RECV; procmgr ipc_recv on it)
    //   [1] un-badged SEND on the log endpoint, derived in init's
    //       CSpace by `bootstrap_procmgr`. Procmgr re-derives badged
    //       SEND caps from this for every child it spawns.
    //   [2] un-badged SEND on svcmgr's service endpoint, derived in
    //       init's CSpace by `bootstrap_procmgr`. Procmgr derives a
    //       badged SEND per child for `ProcessInfo.service_registry_cap`.
    //   [3] map-only Memory cap on the `trust-store` boot module, the
    //       store the bootloader verified the boot against
    //       (docs/signing.md § Trust Store); procmgr copies it, then
    //       drops the cap. Absent when init holds no such module.
    //
    // Data: [the trust store's length in bytes], when cap [3] is present.
    //
    // Round 2 caps:
    //   [0] SEND on devmgr's registry endpoint that carries `PHASE_QUERY`
    //       alone, on which procmgr asks whether a system sleep holds the
    //       disks (docs/power-management.md § Devices).
    //
    // Every per-child allocation routes through memmgr.
    let Ok(pm_service_cap_for_pm) = syscall::cap_derive(procmgr_service_ep, syscall::RIGHTS_ALL)
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot derive procmgr service cap for bootstrap",
        );
        syscall::thread_exit();
    };
    let trust_store = trust_store_for_procmgr(info);
    let pm_caps = [
        pm_service_cap_for_pm,
        pm.log_endpoint_slot,
        pm.registry_endpoint_slot,
        trust_store.map_or(0, |(cap, _)| cap),
    ];
    let pm_data = [trust_store.map_or(0, |(_, len)| len)];
    let (round_caps, round_data): (&[u64], &[u64]) = if trust_store.is_some()
    {
        (&pm_caps, &pm_data)
    }
    else
    {
        (pm_caps.get(..3).unwrap_or_default(), &[])
    };
    let procmgr_child = BootChild {
        name: b"procmgr",
        badge: pm.bootstrap_badge,
        thread: pm.thread,
    };
    let Some(phase_query) = service::derive_phase_query(devmgr_registry_ep)
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot derive procmgr's device phase cap",
        );
        syscall::thread_exit();
    };
    let served = [
        (false, round_caps, round_data),
        (true, &[phase_query][..], &[][..]),
    ]
    .into_iter()
    .try_for_each(|(done, caps, data)| {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        unsafe { serve_child(init_bootstrap_ep, &procmgr_child, ipc_buf, done, caps, data) }
    });
    if served.is_err()
    {
        logging::log(LEVEL_EMERGENCY, "FATAL: procmgr bootstrap serve failed");
        syscall::thread_exit();
    }

    let endpoint_cap = pm.service_ep;

    let Ok(vfsd_service_ep) = syscall::cap_create_endpoint(endpoint_slab())
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot create vfsd service endpoint",
        );
        syscall::thread_exit();
    };

    // Derive a client call cap carrying `SEED_AUTHORITY` so vfsd's
    // `GET_SYSTEM_ROOT_CAP` accepts the init request. MOUNT and UNMOUNT are
    // gated on `MOUNT_AUTHORITY`, which init mints onto the SEND it endows
    // svcmgr with in Phase 3; init issues neither itself.
    let Ok(vfsd_seed_cap) = syscall::cap_derive_badge(
        vfsd_service_ep,
        syscall::RIGHTS_EP_SEND,
        ipc::vfsd_labels::authority_badge(ipc::vfsd_labels::SEED_AUTHORITY),
    )
    else
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: cannot derive SEED_AUTHORITY cap on vfsd service ep",
        );
        syscall::thread_exit();
    };

    // ── Request procmgr to create early services ──────────────────────────────

    let mut thread_caps = service::ServiceThreadCaps {
        memmgr: service::SubstrateCaps {
            thread: mm.mm_thread,
            observer: service::Observer::AddressSpace(mm.mm_aspace),
        },
        procmgr: service::SubstrateCaps {
            thread: pm.thread,
            observer: service::Observer::AddressSpace(pm.aspace),
        },
        ..service::ServiceThreadCaps::default()
    };

    if find_module_by_name(info, module_name::DEVMGR).is_some()
    {
        thread_caps.devmgr = service::create_devmgr_with_caps(
            info,
            endpoint_cap,
            init_bootstrap_ep,
            devmgr_registry_ep,
            svcmgr_service_ep,
            &spawn_env,
            ipc_buf,
        )
        .unwrap_or_default();
    }
    else
    {
        logging::log(LEVEL_ERROR, "no devmgr module");
    }

    // devmgr now holds its own copy of its registry endpoint, and every copy
    // init derived for it is delivered or deleted. init keeps only the rights
    // it derives from (svcmgr's `SEND|GRANT` registry source, badged
    // `SEND`s), so devmgr's copy is the endpoint's only capability with the
    // Receive right: once devmgr is absent or dead, a call on the endpoint
    // (vfsd's create asks devmgr for the block class SEND through it) fails
    // with `NoReceiver` instead of waiting for a receiver that can never come
    // (docs/ipc-design.md § Endpoints).
    let devmgr_registry_ep = keep_send_rights(devmgr_registry_ep, syscall::RIGHTS_EP_SEND_GRANT);

    if find_module_by_name(info, module_name::VFSD).is_some()
    {
        thread_caps.vfsd = service::create_vfsd_with_caps(
            info,
            endpoint_cap,
            init_bootstrap_ep,
            &service::VfsdSpawnCaps {
                registry_ep: devmgr_registry_ep,
                vfsd_service_ep,
            },
            &spawn_env,
            ipc_buf,
        )
        .unwrap_or_default();
    }
    else
    {
        logging::log(LEVEL_ERROR, "no vfsd module");
    }

    // The same for vfsd's service endpoint: init keeps the badged `SEND`s it
    // derives, so once vfsd is absent or dead, Phase 2's
    // `GET_SYSTEM_ROOT_CAP` fails with `NoReceiver` and init halts on its
    // `FATAL` line instead of waiting. It keeps `GRANT`, which a derive
    // cannot add back: the session minters it mints in Phase 3 carry it,
    // since `OPEN_SESSION` and `WATCH_OWNERS` move caps to vfsd.
    let vfsd_service_ep = keep_send_rights(vfsd_service_ep, syscall::RIGHTS_EP_SEND_GRANT);

    logging::log(LEVEL_INFO, "phase 1 bootstrap complete");

    // ── Phase 2: acquire the system-root cap ─────────────────────────────────

    // vfsd self-mounts the root partition at `/` (and the ESP at `/esp`) on
    // its own startup, identifying partitions by GPT type-GUID; init issues
    // no MOUNT and reads no mount-config file.
    //
    // Acquire init's seed system-root cap. vfsd serves this only once root
    // is mounted, so the call blocks until the root filesystem is up. The
    // cap drives every Phase 3 walk-and-spawn — children receive a
    // `cap_copy` via `procmgr_labels::CONFIGURE_NAMESPACE`. The
    // `SEED_AUTHORITY` badged cap is required by vfsd's gate.
    let system_root_cap = mount::request_system_root(vfsd_seed_cap, ipc_buf);
    if system_root_cap == 0
    {
        logging::log(
            LEVEL_EMERGENCY,
            "FATAL: GET_SYSTEM_ROOT_CAP from vfsd failed",
        );
        syscall::thread_exit();
    }

    // init-logd (the serial-writer thread) serves the master log endpoint
    // and writes serial directly until the svcmgr-launched real-logd pulls
    // `HANDOVER_PULL`; it outlives init's main thread, so procmgr reaps init
    // only once both init threads have exited (reap-on-threadless). svcmgr
    // launches real-logd post-handover from the reserved log-sink sources
    // endowed in Phase 3.
    logging::log(LEVEL_INFO, "phase 2 bootstrap complete");

    // ── Phase 3: svcmgr, service registration, handover ────────────────────

    // The free-RAM memory caps `finalize_memmgr` could not fit in memmgr's single
    // bootstrap round remain solely init's, at slots at or above this floor.
    // The reap walk donates them to memmgr's pool; below the floor are the
    // memory caps MemoryAlloc consumed or finalize already forwarded.
    let mem_reap_floor = info.memory_base.saturating_add(alloc.next_idx);
    service::phase3_svcmgr_handover(
        info,
        endpoint_cap,
        init_bootstrap_ep,
        svcmgr_service_ep,
        devmgr_registry_ep,
        vfsd_service_ep,
        memmgr_service_ep,
        system_root_cap,
        (log_ep, log_endpoints.handover),
        thread_caps,
        ipc_buf,
        init_logd_thread_cap,
        mem_reap_floor,
        alloc.orphan_memory_caps(),
        &spawn_env,
    );
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> !
{
    logging::log(LEVEL_EMERGENCY, "PANIC");
    syscall::thread_exit();
}
