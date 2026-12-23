// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/src/main.rs

//! Tier-1 userspace service that owns the userspace RAM memory-cap pool.
//!
//! memmgr serves memory-cap allocation, release, and per-process accounting over
//! IPC. See `services/memmgr/docs/{memory-pool,ipc-interface}.md` for the authoritative
//! contracts. memmgr is `no_std` and cannot bootstrap a heap against itself;
//! its bookkeeping lives in a self-hosted arena of pages carved from its own
//! pool (`memmgr-free-pool`).

#![no_std]
#![no_main]
#![expect(
    clippy::cast_possible_truncation,
    reason = "targets 64-bit only; u64/usize conversions lossless"
)]

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use free_pool::{
    ArenaLayout, Attachment, CHUNK_BYTES, CacheFill, ChargeError, ChunkState, Commit, CommitNeed,
    DEMAND_CHUNK_PAGES, DeferredRun, DemandRegion, Evict, Fit, FrameDesc, FreeRun, GRANT_RUN_SLOTS,
    Grant, HANDLE_SLOTS, Ledger, MAX_GRANT_RUNS, NO_MAX, NO_REGION_ID, NODE_NULL, Node, NodeError,
    NodeHandle, NodeIdx, NodeOrder, NodeSpec, OWN_CAP, PRESSURE_SLICE, PROCESS_SLOTS,
    PT_DONATION_PAGES, PressureBits, PressureLevel, PressureState, RecheckBudget, RegionError,
    ResidentPath, ResizeError, SLOT_CACHE_MARK, SLOT_CACHE_SLOTS, SUB_NODE_SLOTS, SUPERPAGE_BYTES,
    SealError, SelectError, Share, SlotCache, SlotStore, Superpages, Teardown, TeardownBudget,
    WindowCuts, WordStore, ZERO_FRAME_SPAN, arena::Slot, chunk::table_height, chunk_count,
    chunk_for, commit::grow_need, commit::regrow_need, fault_window, leaf_windows, pending_from,
    region_grants, region_slots, reserve_pages,
};

use free_pool::lock::{
    HoldTimes, Once, ReaderSlot, SpinReadGuard, SpinRwLock, SpinWriteGuard, StripeGuard, Stripes,
};
use free_pool::window::{WINDOW_CHUNKS, WindowRuns};
use ipc::badge::{Badge, Kind, Rights};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels};
use process_abi::{PROCESS_ABI_VERSION, ProcessInfo, StartupInfo, process_info_ref};
use syscall_abi::{
    FAULT_ACCESS_WRITE, MAP_EXECUTABLE, MAP_READ, MAP_WRITABLE, PAGE_SIZE, SyscallError,
};

use crate::chunk_space::ChunkSpace;

mod capture;
mod chunk_space;
mod disk;
mod evict;
mod object;

// memmgr's handlers grow the arena and fund its page tables from inside a
// request (a grant, a fault), nesting the growth path under the handler's
// own frames; declare a 12-page (48 KiB) main-thread stack instead of the
// default 8 (32 KiB).
process_abi::stack_pages!(12);

// Wire contract: the chunk table's chunk is the unit `SHRINK_REGION` and
// `DISCARD_RANGE` take, which clients read as `DEMAND_CHUNK_BYTES`.
const _: () = assert!(CHUNK_BYTES == memmgr_labels::DEMAND_CHUNK_BYTES);

// ── Bespoke runtime ─────────────────────────────────────────────────────────
//
// memmgr cannot share `std::sys::seraph::_start`: that path bootstraps a heap
// by calling `REQUEST_MEMORY_CAPS` against memmgr itself, and memmgr must serve
// that call. The bespoke `_start` here runs on `core` + raw syscalls only.

#[unsafe(no_mangle)]
pub extern "C" fn _start(info_ptr: u64) -> !
{
    // SAFETY: init's loader maps a valid ProcessInfo page and delivers its VA
    // in `info_ptr` before starting this thread; the page remains mapped for the
    // process's lifetime.
    let info: &ProcessInfo = unsafe { process_info_ref(info_ptr) };

    if info.version != PROCESS_ABI_VERSION
    {
        syscall::thread_exit();
    }

    let startup = StartupInfo {
        ipc_buffer: info.ipc_buffer_vaddr as *mut u8,
        creator_endpoint: info.creator_endpoint_cap,
        self_thread: info.self_thread_cap,
        self_aspace: info.self_aspace_cap,
        self_cspace: info.self_cspace_cap,
        procmgr_endpoint: info.procmgr_endpoint_cap,
        memmgr_endpoint: info.memmgr_endpoint_cap,
        service_registry_cap: info.service_registry_cap,
        stdin_memory_cap: info.stdin_memory_cap,
        stdout_memory_cap: info.stdout_memory_cap,
        stderr_memory_cap: info.stderr_memory_cap,
        system_root_cap: info.system_root_cap,
        current_dir_cap: info.current_dir_cap,
        stdin_data_notification_cap: info.stdin_data_notification_cap,
        stdin_space_notification_cap: info.stdin_space_notification_cap,
        stdout_data_notification_cap: info.stdout_data_notification_cap,
        stdout_space_notification_cap: info.stdout_space_notification_cap,
        stderr_data_notification_cap: info.stderr_data_notification_cap,
        stderr_space_notification_cap: info.stderr_space_notification_cap,
        tls_template_vaddr: info.tls_template_vaddr,
        tls_template_filesz: info.tls_template_filesz,
        tls_template_memsz: info.tls_template_memsz,
        tls_template_align: info.tls_template_align,
        args_blob: &[],
        args_count: 0,
        env_blob: &[],
        env_count: 0,
        stack_top_vaddr: info.stack_top_vaddr,
        stack_pages: info.stack_pages,
        pager_endpoint_cap: info.pager_endpoint_cap,
        pager_badge: info.pager_badge,
        main_tls_vaddr: info.main_tls_vaddr,
    };

    main(&startup, info.sched_control_cap)
}

/// memmgr's exit code on a panic. Any end of its address space is its death,
/// which powers the system off (docs/supervision.md § Core Set and System
/// Death); the code only tells a panic from a fault in the end's reason.
const PANIC_EXIT_CODE: u32 = 1;

/// End memmgr's address space, whichever thread panicked: a receive thread's
/// exit alone would end nothing its observers see, and one that panicked
/// under G would leave every other receive thread spinning on it.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> !
{
    syscall::process_exit(PANIC_EXIT_CODE);
}

// ── State ────────────────────────────────────────────────────────────────────

/// Rights every pool frame MUST carry. A pool frame is general anonymous RAM:
/// memmgr derives an R / RW / RX inner from it on demand (`cap_derive`, which
/// only narrows), so the outer must hold `RIGHTS_MEM_WRITE` and
/// `RIGHTS_MEM_EXECUTE`, plus RETYPE so a consumer can still retype the frame,
/// and PHYS so memmgr can read the run's physical base and a phys-class
/// consumer's grant keeps it (`grant_rights`). MAP is omitted from the check:
/// the kernel grants read at every map (`sys_mem_map`) and the bulk usable-RAM
/// caps carry it anyway. Enforced
/// at both pool entry points (`ingest_pool`, `handle_donate_memory_caps`) so a
/// kernel mint-rights regression fails loudly instead of surfacing as an
/// intermittent consumer fault.
const POOL_FRAME_RIGHTS: u64 = syscall::RIGHTS_MEM_WRITE
    | syscall::RIGHTS_MEM_EXECUTE
    | syscall::RIGHTS_MEM_RETYPE
    | syscall::RIGHTS_MEM_PHYS;

/// `va` stamped on a frame descriptor memmgr did **not** map itself
/// (`REQUEST_MEMORY_CAPS` grants, client page-table donations and bootstrap
/// arenas), which sits on the process record's frame list and which a grant
/// sealed into a memory object keeps. A demand-fault run
/// carries its mapped page base instead, which places it in its chunk of the
/// region's chunk table ([`free_pool::Ledger::back_chunk`]).
const FRAME_VA_UNMAPPED: u64 = u64::MAX;

// ── Private VA zones ─────────────────────────────────────────────────────────
//
// memmgr is `no_std`: it has no byte heap and no reservation arena, so the
// `process-layout` zones below the bootstrap windows (the std heap and
// reservation-arena zones) are free in its address space. memmgr's private
// windows, in address order, all below `MAIN_TLS_WINDOW.base`:
//
//   eviction windows    [evict::EVICT_ZONE_VA, + 192 KiB)   a job's input, a
//                                                            restore's victim
//   chunk windows       [chunk_space::CHUNK_WINDOW_ZONE_VA,  a window per CPU:
//                        CHUNK_WINDOW_ZONE_END)              a chunk's store
//                                                            runs, its runs,
//                                                            or a swap
//                                                            service's buffer
//   receive threads     [THREAD_ZONE_VA, THREAD_ZONE_END)   a slot per CPU:
//                                                            a stack, an IPC
//                                                            buffer page and
//                                                            a chunk buffer
//   swap slot map       [disk::SWAP_SLOTS_VA, + 2 GiB)     slot words
//   phys-table scratch  [PHYS_TABLE_TEMP_VA, + 8 GiB)      one page, per-boot drawn
//   process index       [PROCESS_INDEX_VA, PROCESS_INDEX_END)  bucket heads
//   metadata arena      [drawn base, META_ARENA_LOW_END)    arena pages, then
//   arena high zone     [META_ARENA_HIGH_BASE, ...)          above the shared
//                                                            layout ceiling
//
// The high zone exists only where the paging mode's user half is wider than
// the shared 2^38 layout ceiling (x86-64 4- or 5-level, Sv48, Sv57); under Sv39 the
// kernel refuses the map and the arena ends at the low zone, which outlasts
// the RAM such a machine can hold.

/// Base of the receive-thread zone: one slot of [`THREAD_SLOT_PAGES`] for
/// each CPU, slot `c` for the receive thread hard-affine to CPU `c`
/// ([`make_receive_thread`]). A slot holds, from its base, an unmapped guard
/// page, the thread's stack, a guard page, its IPC buffer page, a guard page,
/// and the thread's chunk buffer ([`ChunkBuf`]), the next slot's leading
/// guard page after it. Slot 0 holds only the chunk buffer: CPU 0's receive
/// thread is the main thread, whose stack and IPC page init placed.
/// Deterministic: nothing but memmgr can read memmgr's address space. The
/// shutdown case's core-death kill names the zone to tell a receive thread's
/// stop from the main thread's
/// (`xtask/src/commands/test/shutdown/core_death.rs`, kept in sync).
const THREAD_ZONE_VA: u64 = 0x0000_0001_4000_0000;

/// Pages of one receive thread's slot of the zone.
const THREAD_SLOT_PAGES: u64 = 32;

/// Stack pages of a receive thread: the main thread's (`stack_pages!`
/// above), since every receive thread runs the same handlers.
const RECEIVE_STACK_PAGES: u64 = 12;

/// Pages of the run a receive thread's slot maps: its stack and its IPC
/// buffer page.
const RECEIVE_RUN_PAGES: u64 = RECEIVE_STACK_PAGES + 1;

/// Exclusive end of the receive-thread zone: a slot for every CPU the kernel
/// can bring up (1 GiB of VA).
const THREAD_ZONE_END: u64 = THREAD_ZONE_VA + THREAD_SLOTS * THREAD_SLOT_PAGES * PAGE_SIZE;

/// Slots of the receive-thread zone: one for every CPU the kernel can bring
/// up.
const THREAD_SLOTS: u64 = boot_protocol::MAX_CPUS as u64;

// Each memmgr thread, the main one and one receive thread for each other CPU,
// zeroes one grant at a time, so a record's count of grants being zeroed
// never reaches its bound ([`zero_grant`]).
const _: () = assert!(THREAD_SLOTS <= free_pool::arena::RegionIds::ZEROING_MAX);

/// Pages of a receive thread's chunk buffer: a chunk, the most pages a
/// restore or a capture's chunk decodes, and one batch of `SYS_MEMORY_WRITE`
/// (core/kernel/docs/syscalls.md § `SYS_MEMORY_WRITE` (83)).
const CHUNK_BUF_PAGES: u64 = DEMAND_CHUNK_PAGES as u64;

/// Page of a slot that holds its IPC buffer page: past the leading guard
/// page, the stack and a guard page.
const IPC_PAGE_OFFSET: u64 = RECEIVE_STACK_PAGES + 2;

/// Page of a slot where its chunk buffer begins: past the IPC buffer page and
/// a guard page.
const CHUNK_BUF_OFFSET: u64 = IPC_PAGE_OFFSET + 2;

/// Bytes of a chunk buffer.
pub(crate) const CHUNK_BUF_BYTES: usize = CHUNK_BYTES as usize;

/// A receive thread's own buffer, where it decodes a chunk's pages before it
/// writes them into the frames that take them through the kernel
/// (`SYS_MEMORY_WRITE`), which reads a page-aligned source: a restore's
/// (`evict::restore`) and a capture's (`capture::chunk`). A `SWAP_RESTORE`
/// copies and opens a slot's bytes in it first (`disk::restore`). It lies in the
/// thread's slot of the receive-thread zone ([`THREAD_ZONE_VA`]), mapped once
/// when the thread starts, and only that thread reaches it, through its
/// [`Answer`] (services/memmgr/docs/memory-pool.md § Receive threads).
#[repr(C, align(4096))]
pub(crate) struct ChunkBuf(pub(crate) [u8; CHUNK_BUF_BYTES]);

const _: () = assert!(core::mem::align_of::<ChunkBuf>() as u64 == PAGE_SIZE);
const _: () = assert!(CHUNK_BUF_PAGES * PAGE_SIZE == CHUNK_BYTES);

/// Degraded-fallback scratch VA in memmgr's address space for mapping the
/// bootstrap phys-table memory cap, and the base of its per-boot draw
/// window (ASLR, #39). One page; mapped RO during `bootstrap_from_init`,
/// unmapped before the dispatch loop entry.
const PHYS_TABLE_TEMP_VA: u64 = 0x0000_0002_0000_0000;

/// Log2 of the number of page-aligned phys-table scratch slots (= bits of
/// base entropy): the drawn VA lies in an 8 GiB window above the default.
const PHYS_TABLE_TEMP_SLOTS_LOG2: u32 = 21;

/// Base of the process index's bucket array (`ProcessIndex`), grown one page
/// at a time from the pool. Deterministic: it holds only arena indices.
const PROCESS_INDEX_VA: u64 = 0x0000_0004_0000_0000;

/// Exclusive end of the bucket-array window (1 GiB, 2^27 buckets). Past it
/// the index stops splitting and its chains lengthen; it bounds no capacity.
const PROCESS_INDEX_END: u64 = 0x0000_0004_4000_0000;

/// Degraded-fallback base VA of the metadata arena, and the base of its
/// per-boot draw window (ASLR, #39).
const META_ARENA_BASE_DEFAULT: u64 = PROCESS_INDEX_END;

/// Log2 of the number of page-aligned arena-base slots (= bits of base
/// entropy): the drawn base lies in an 8 GiB window above the default. It
/// sizes only the ASLR window, not the arena.
const META_ARENA_SLOTS_LOG2: u32 = 21;

/// Exclusive end of the arena's low zone: the lowest bootstrap window
/// `process-layout` draws in memmgr's address space.
const META_ARENA_LOW_END: u64 = process_layout::MAIN_TLS_WINDOW.base;

/// Base of the arena's high zone: the shared layout ceiling, above which
/// memmgr's address space holds no `process-layout` surface (memmgr is
/// `no_std`, with no heap or reservation arena in the growth zones above it).
const META_ARENA_HIGH_BASE: u64 = process_layout::LAYOUT_VA_CEILING;

/// Exclusive end of the arena's high zone: the largest user half among the
/// supported paging modes (Sv57 and 5-level paging). The boot's own mode
/// refuses the map earlier where its user half is smaller.
const META_ARENA_HIGH_END: u64 = 1 << 56;

// Zone-map invariants: each window ends before the next begins, and the
// arena's worst-case base draw leaves its low zone non-empty.
const _: () = {
    assert!(evict::EVICT_ZONE_END <= chunk_space::CHUNK_WINDOW_ZONE_VA);
    assert!(chunk_space::CHUNK_WINDOW_ZONE_END <= THREAD_ZONE_VA);
    assert!(THREAD_ZONE_VA.is_multiple_of(PAGE_SIZE) && THREAD_ZONE_END <= disk::SWAP_SLOTS_VA);
    assert!(CHUNK_BUF_OFFSET + CHUNK_BUF_PAGES <= THREAD_SLOT_PAGES);
    assert!(disk::SWAP_SLOTS_END <= PHYS_TABLE_TEMP_VA);
    assert!(PHYS_TABLE_TEMP_VA + (1 << (PHYS_TABLE_TEMP_SLOTS_LOG2 + 12)) <= PROCESS_INDEX_VA);
    assert!(PROCESS_INDEX_END <= META_ARENA_BASE_DEFAULT);
    assert!(META_ARENA_BASE_DEFAULT + (1 << (META_ARENA_SLOTS_LOG2 + 12)) < META_ARENA_LOW_END);
    assert!(META_ARENA_LOW_END <= META_ARENA_HIGH_BASE);
};

/// Arena slot storage: the arena's mapped pages at the boot's [`ArenaLayout`].
struct MappedSlots
{
    layout: ArenaLayout,
}

// SAFETY: `slot_ptr` returns the slot's address in the arena window,
// which `read` and `write` reach, or null outside the layout; slots are
// 8-aligned and never straddle a page, and `arena_grow` maps each page
// writable before the arena carves it, and the arena never gives a carved
// page back.
unsafe impl SlotStore for MappedSlots
{
    unsafe fn read(&self, idx: NodeIdx) -> Slot
    {
        let Some(va) = self.layout.slot_va(idx)
        else
        {
            return Slot {
                node: Node::Free,
                next: NODE_NULL,
            };
        };
        // SAFETY: the caller's contract puts `idx` in a carved arena page,
        // which `arena_grow` mapped writable at `layout.page_va` before
        // carving; slots are 8-aligned and never straddle a page.
        unsafe { core::ptr::read(va as *const Slot) }
    }

    unsafe fn write(&mut self, idx: NodeIdx, slot: Slot)
    {
        if let Some(va) = self.layout.slot_va(idx)
        {
            // SAFETY: as in `read`.
            unsafe { core::ptr::write(va as *mut Slot, slot) };
        }
    }

    unsafe fn replace(&mut self, idx: NodeIdx, slot: Slot) -> Slot
    {
        let Some(va) = self.layout.slot_va(idx)
        else
        {
            return Slot {
                node: Node::Free,
                next: NODE_NULL,
            };
        };
        // SAFETY: as in `read`.
        unsafe { core::ptr::replace(va as *mut Slot, slot) }
    }

    unsafe fn slot_ptr(&self, idx: NodeIdx) -> *mut Slot
    {
        // A pointer to the slot's mapped bytes, as `read` reaches them; null
        // outside the layout.
        self.layout
            .slot_va(idx)
            .map_or(core::ptr::null_mut(), |va| va as *mut Slot)
    }
}

/// Word storage mapped from `base`: the process index's bucket heads from
/// [`PROCESS_INDEX_VA`] and the swap slot map's words from
/// [`disk::SWAP_SLOTS_VA`].
struct MappedWords
{
    base: u64,
}

impl WordStore for MappedWords
{
    unsafe fn read(&self, i: u64) -> u64
    {
        // SAFETY: the caller's contract puts word `i` in a page its owner
        // (`ensure_index`, `disk::grow_slots`) mapped writable at
        // `base + page * PAGE_SIZE`.
        unsafe { core::ptr::read(self.base.saturating_add(i.saturating_mul(8)) as *const u64) }
    }

    unsafe fn write(&mut self, i: u64, v: u64)
    {
        // SAFETY: as in `read`.
        unsafe {
            core::ptr::write(self.base.saturating_add(i.saturating_mul(8)) as *mut u64, v);
        };
    }
}

/// The process index's word storage.
const INDEX_WORDS: MappedWords = MappedWords {
    base: PROCESS_INDEX_VA,
};

/// The swap slot map's word storage.
const SWAP_SLOT_WORDS: MappedWords = MappedWords {
    base: disk::SWAP_SLOTS_VA,
};

type MemLedger = Ledger<MappedSlots, MappedWords>;

/// Layout the ledger starts with; [`ledger_init`] replaces it with the drawn
/// one before any page is carved.
const LAYOUT_DEFAULT: ArenaLayout = ArenaLayout {
    low_base: META_ARENA_BASE_DEFAULT,
    low_end: META_ARENA_LOW_END,
    high_base: META_ARENA_HIGH_BASE,
    high_end: META_ARENA_HIGH_END,
};

// All bookkeeping (arena, free pool, deferred list, process index) lives in
// one ledger so it never lands on a syscall stack frame. The
// ledger lock G owns it: a receive thread reaches it only through the guard
// it takes,
// exclusive ([`lock_ledger`]) or, for the common demand fault, shared
// ([`read_ledger`]), so no thread reaches it while another holds it
// exclusively, and no reference to it lives across a release of G
// ([`release_for`])
// (services/memmgr/docs/memory-pool.md § Concurrency). The compression worker
// (`evict.rs`) touches none of it.
static LEDGER: SpinRwLock<MemLedger> = SpinRwLock::new(Ledger::new(
    MappedSlots {
        layout: LAYOUT_DEFAULT,
    },
    INDEX_WORDS,
    SWAP_SLOT_WORDS,
    merge,
));

/// The per-process stripe locks: a request takes the stripe of the process it
/// acts for before G and keeps it until its reply is settled
/// ([`Answer::settle`]), so no request acting for that process runs between
/// the reply's effect and its undo; a grant drops it for its zero, before it
/// has any effect, and takes it again after ([`release_turn_for`])
/// (services/memmgr/docs/memory-pool.md § Concurrency).
static STRIPES: Stripes = Stripes::new();

/// The kinds of hold of G that [`HOLDS`], and for the first
/// [`SHARED_KINDS`] of them [`SHARED_HOLDS`], count apart, each with its index
/// there, which orders its words in `QUERY_POOL_STATUS`
/// (services/memmgr/docs/ipc-interface.md § Label 6). A hold takes the kind
/// its holder last set ([`Held::set_kind`]) before its release, `Other` when
/// none was set.
#[derive(Clone, Copy)]
enum HoldKind
{
    /// A fault's holds until its run is mapped: the selection and record of
    /// its run, the funding of its map, an undo; and the one hold of a fault
    /// that maps no run, with its turn's tail.
    FaultTake = 0,
    /// A fault's hold after its map: the unpin and its turn's tail.
    FaultEnd = 1,
    /// A cache refill's holds ([`refill_cache`]), from its reply's send.
    Refill = 2,
    /// Every other hold.
    Other = 3,
}

/// The kinds of [`HoldKind`].
const HOLD_KINDS: usize = 4;

/// The exclusive holds of G by kind and their cycle-counter ticks
/// ([`hold_ticks`]), reported in `QUERY_POOL_STATUS`
/// (services/memmgr/docs/ipc-interface.md § Label 6), so a measurement shows
/// which sections of the fault path hold G and for how long
/// (services/memmgr/docs/memory-pool.md § Concurrency). Every hold that
/// counts excludes every other, as [`HoldTimes`] requires; the shared holds
/// count apart ([`SHARED_HOLDS`]).
static HOLDS: HoldTimes<HOLD_KINDS> = HoldTimes::new();

/// The cycle counter of this CPU, which times a hold of G ([`HOLDS`]). A
/// hold is taken and released on one CPU, since only the receive threads
/// take G and each runs on its own CPU from before its first hold (the main
/// thread pins itself to CPU 0 before `ledger_init`), so its ticks are that
/// CPU's alone.
fn hold_ticks() -> u64
{
    bench::Counters::open().read().cycles
}

/// G, held exclusively by this thread: the way to the ledger, and the kind
/// and start of the hold, which its release counts ([`HOLDS`]).
struct Held
{
    guard: SpinWriteGuard<'static, MemLedger>,
    kind: HoldKind,
    /// [`hold_ticks`] at the take.
    taken: u64,
}

impl Held
{
    /// Count the hold of G that ends now ([`HOLDS`]).
    fn count_hold(&self)
    {
        HOLDS.count(self.kind as usize, self.taken, hold_ticks());
    }

    /// Count the hold this guard is in, and every later one, as `kind`.
    fn set_kind(&mut self, kind: HoldKind)
    {
        self.kind = kind;
    }
}

impl core::ops::Deref for Held
{
    type Target = MemLedger;

    fn deref(&self) -> &MemLedger
    {
        &self.guard
    }
}

impl core::ops::DerefMut for Held
{
    fn deref_mut(&mut self) -> &mut MemLedger
    {
        &mut self.guard
    }
}

impl Drop for Held
{
    // Before the guard, a field, drops and releases G.
    fn drop(&mut self)
    {
        self.count_hold();
    }
}

/// Take G for a section of a turn, which starts the section's one deferred
/// recheck ([`recheck_deferred`]).
fn lock_ledger() -> Held
{
    let guard = LEDGER.write();
    let mut held = Held {
        guard,
        kind: HoldKind::Other,
        taken: hold_ticks(),
    };
    begin_section(&mut held);
    held
}

/// The reader slots G's shared takes mark ([`SpinRwLock::read`]). A receive
/// thread marks the slot of its CPU, taken modulo the slots installed: the
/// main thread CPU 0's, every other thread the slot of the CPU it is
/// hard-affine to. `main` installs one for each CPU up to this count before
/// its first hold of G, so an exclusive take reads only slots a thread may
/// mark, and on a machine of more CPUs threads share a slot, contending only
/// on its line. The count covers every CPU count the project boots
/// (docs/testing.md § Coverage tiers) at 8 KiB.
const READER_SLOTS: usize = 128;

/// The slots of [`READER_SLOTS`], each alone on its cache line.
static READERS: [ReaderSlot; READER_SLOTS] = [const { ReaderSlot::new() }; READER_SLOTS];

/// The kinds of hold of G a receive thread takes shared, the first of
/// [`HoldKind`]: a demand fault's hold until its run is recorded
/// ([`HoldKind::FaultTake`]) and its hold after the map
/// ([`HoldKind::FaultEnd`]).
const SHARED_KINDS: usize = 2;

/// One reader slot's shared holds of G by kind, alone on its cache line.
#[repr(align(64))]
struct SharedHolds(HoldTimes<SHARED_KINDS>);

/// The shared holds of G by kind, one [`SharedHolds`] per reader slot
/// ([`READERS`]), counted by the thread that marks the slot and reported
/// summed in `QUERY_POOL_STATUS` (services/memmgr/docs/ipc-interface.md
/// § Label 6). Only one thread marks a slot while there are no more CPUs
/// than slots, so each count is made by one holder at a time, as
/// [`HoldTimes`] requires; threads that share a slot can lose a count of
/// it, never corrupt one.
static SHARED_HOLDS: [SharedHolds; READER_SLOTS] =
    [const { SharedHolds(HoldTimes::new()) }; READER_SLOTS];

/// The reader slot of the receive thread of CPU `cpu`.
fn reader_slot(cpu: u64) -> usize
{
    // The remainder is below `READER_SLOTS`, so it fits a `usize`.
    cpu.checked_rem(READER_SLOTS as u64)
        .and_then(|s| usize::try_from(s).ok())
        .unwrap_or(0)
}

/// Install the reader slots of G, one for each of the `cpus` CPUs up to
/// [`READER_SLOTS`], before the first hold of G and before any other receive
/// thread starts ([`SpinRwLock::install_readers`]).
fn install_readers(cpus: u64)
{
    let count = usize::try_from(cpus.clamp(1, READER_SLOTS as u64)).unwrap_or(READER_SLOTS);
    let _ = LEDGER.install_readers(READERS.get(..count).unwrap_or(READERS.as_slice()));
}

/// G, held shared by a receive thread for a demand fault
/// (services/memmgr/docs/memory-pool.md § Concurrency): the way to read the
/// ledger, and the reader slot, kind and start of the hold, which its release
/// counts ([`SHARED_HOLDS`]). A shared hold has no section state.
struct SharedHeld
{
    guard: SpinReadGuard<'static, MemLedger>,
    /// The holder's reader slot ([`reader_slot`]).
    slot: usize,
    kind: HoldKind,
    /// [`hold_ticks`] at the take.
    taken: u64,
}

/// Take G shared, for a hold of kind `kind`, marking reader slot `slot`.
fn read_ledger(slot: usize, kind: HoldKind) -> SharedHeld
{
    let guard = LEDGER.read(slot);
    let taken = hold_ticks();
    SharedHeld {
        guard,
        slot,
        kind,
        taken,
    }
}

impl core::ops::Deref for SharedHeld
{
    type Target = MemLedger;

    fn deref(&self) -> &MemLedger
    {
        &self.guard
    }
}

impl Drop for SharedHeld
{
    // Before the guard, a field, drops and releases the hold.
    fn drop(&mut self)
    {
        if let Some(holds) = SHARED_HOLDS.get(self.slot)
        {
            holds.0.count(self.kind as usize, self.taken, hold_ticks());
        }
    }
}

/// Move the turn of `answer` from the stripe it holds to the stripe of the
/// process `key` ([`STRIPES`]), and run `f` there with the thread's chunk
/// space, all with G released ([`release_for`]): a request that arrives on
/// one process's stripe and acts on another's chunk (`SWAP_RESTORE`, on the
/// swap service's) moves to it before it acts. The order holds by
/// construction: the turn drops its stripe before it takes the next, so it
/// never holds two, and takes it with G released, so a stripe is always taken
/// before G (services/memmgr/docs/memory-pool.md § Concurrency). The new
/// stripe is released once the reply is settled, as the turn's first would
/// have been.
fn switch_stripe<R>(
    held: &mut Held,
    answer: &mut Answer,
    key: u64,
    f: impl FnOnce(&mut ChunkSpace) -> R,
) -> R
{
    release_for(held, || {
        // The stripe held goes before the next is taken.
        drop(answer.stripe.take());
        answer.stripe = Some(STRIPES.lock(key));
        f(&mut answer.space)
    })
}

/// Run `f` with G released, after sending the limit events of the section
/// it ends ([`signal_limits`]), and take G again for a new section, of the
/// same kind ([`HOLDS`]). G is never held across a receive, a reply, a wait
/// or a yield, which `f` makes.
fn release_for<R>(held: &mut Held, f: impl FnOnce() -> R) -> R
{
    signal_limits(held);
    held.count_hold();
    let r = held.guard.unlocked(f);
    held.taken = hold_ticks();
    begin_section(held);
    r
}

/// The times memmgr made an evicted chunk resident, for a fault
/// ([`evict::make_resident`]) or a `SWAP_RESTORE` (`disk`), a count, and the
/// microseconds G was held for them, reported in `QUERY_POOL_STATUS`
/// `data[28]` and `data[29]` (services/memmgr/docs/ipc-interface.md
/// § Label 6): the sections of each under G, its admission, selection and
/// record and its completion, or a remap's one section, but neither the fill
/// and the map, which run with G released (`evict::restore`), nor a
/// page-table funding they take G for, so these show what a restore costs the
/// other receive threads ([`RestoreClock`]).
static RESTORES: AtomicU64 = AtomicU64::new(0);
static RESTORE_HELD_US: AtomicU64 = AtomicU64::new(0);

/// The microseconds one restore holds G ([`RESTORES`]): running from its
/// start, under G, paused while the restore releases G, and counted once at
/// its end.
pub(crate) struct RestoreClock
{
    held_us: u64,
    /// [`elapsed_us`] when the clock last ran on, `None` while paused.
    since: Option<u64>,
}

impl RestoreClock
{
    /// A clock running from now, G held.
    pub(crate) fn start() -> Self
    {
        Self {
            held_us: 0,
            since: Some(elapsed_us()),
        }
    }

    /// G is released: the clock stops.
    pub(crate) fn pause(&mut self)
    {
        if let Some(since) = self.since.take()
        {
            self.held_us = self
                .held_us
                .saturating_add(elapsed_us().saturating_sub(since));
        }
    }

    /// G is held again: the clock runs on.
    pub(crate) fn resume(&mut self)
    {
        if self.since.is_none()
        {
            self.since = Some(elapsed_us());
        }
    }

    /// Count the restore and the microseconds it held G ([`RESTORES`]).
    pub(crate) fn count(mut self)
    {
        self.pause();
        RESTORES.fetch_add(1, Ordering::Relaxed);
        RESTORE_HELD_US.fetch_add(self.held_us, Ordering::Relaxed);
    }
}

/// The microseconds since boot (`SystemInfoType::ElapsedUs`), `0` when the
/// kernel refuses the read.
pub(crate) fn elapsed_us() -> u64
{
    syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// memmgr's own `AddressSpace` cap, for arena and index page maps and their
/// page-table funding. Set once at boot, before any other thread starts, and
/// only read after.
static SELF_ASPACE: AtomicU64 = AtomicU64::new(0);

fn self_aspace() -> u64
{
    SELF_ASPACE.load(Ordering::Acquire)
}

/// Record memmgr's own `AddressSpace` cap and draw the arena base (ASLR,
/// #39). Called once at boot, before any page is carved. A failed draw — a
/// kernel-contract violation once the pool is seeded — degrades to the
/// deterministic default base.
fn ledger_init(self_aspace_cap: u64)
{
    let low_base =
        match syscall::random_u64()
        {
            Ok(r) => META_ARENA_BASE_DEFAULT
                .saturating_add((r & ((1 << META_ARENA_SLOTS_LOG2) - 1)) << 12),
            Err(_) => META_ARENA_BASE_DEFAULT,
        };
    SELF_ASPACE.store(self_aspace_cap, Ordering::Release);
    let mut held = lock_ledger();
    let l = &mut *held;
    *l = Ledger::new(
        MappedSlots {
            layout: ArenaLayout {
                low_base,
                ..LAYOUT_DEFAULT
            },
        },
        INDEX_WORDS,
        SWAP_SLOT_WORDS,
        merge,
    );
    l.arena.set_reserve(ARENA_RETURN_RESERVE);
    // On a machine of more than one NUMA node each run that joins the pool is
    // filed under its node, read once from the kernel; on one, no run's node
    // is read (services/memmgr/docs/memory-pool.md § Free-Pool Data
    // Structure).
    let nodes = syscall::node_count().unwrap_or(1).max(1);
    NODES.store(nodes, Ordering::Relaxed);
    if nodes > 1
    {
        l.pool.place_by(node_of);
    }
}

/// The NUMA nodes the kernel reports (`SystemInfoType::NodeCount`), at least
/// 1: read once by [`ledger_init`], before the first request.
static NODES: AtomicU64 = AtomicU64::new(1);

// ── Pool primitives ──────────────────────────────────────────────────────────

/// The node class of the run of Memory cap `cap` (`free_pool::node_class`):
/// the node the kernel places its region on (`CAP_INFO_MEMORY_NODE`), or the
/// none class for a region no one node holds or a cap the kernel refuses to
/// read.
fn node_of(cap: u64) -> u16
{
    free_pool::node_class(
        syscall::cap_info(cap, syscall_abi::CAP_INFO_MEMORY_NODE)
            .unwrap_or(syscall_abi::MEMORY_NODE_NONE),
    )
}

/// The order in which the receive thread of CPU `cpu` takes the nodes' free
/// runs for its cache (`free_pool::NodeOrder`): its CPU's node, then the
/// others by their distance from it. Read from the kernel once, when the
/// thread starts to serve; on a machine of one node, or a kernel that answers
/// no topology, node 0 alone.
fn node_order(cpu: u64) -> NodeOrder
{
    let count = syscall::node_count().unwrap_or(1);
    if count <= 1
    {
        return NodeOrder::ONE_NODE;
    }
    order_from(syscall::cpu_node(cpu).unwrap_or(0), count)
}

/// The order [`node_order`] gives a receive thread of node class `home`, for
/// a demand fault's selection that its home node cannot back
/// (`free_pool::FreePool::select_near`): rebuilt from the kernel's distances
/// rather than kept, so memmgr holds no table of orders by node, at the cost
/// of one distance read for each other node on that path alone.
fn home_order(home: u16) -> NodeOrder
{
    order_from(u64::from(home), NODES.load(Ordering::Relaxed))
}

/// The order from node `home` of a machine of `count` nodes, by the
/// kernel's distances (`SystemInfoType::NodeDistance`).
fn order_from(home: u64, count: u64) -> NodeOrder
{
    NodeOrder::by_distance(
        u32::try_from(home).unwrap_or(u32::MAX),
        u32::try_from(count).unwrap_or(u32::MAX),
        |from, to| {
            syscall::node_distance(u64::from(from), u64::from(to))
                .map_or(u32::MAX, |d| u32::try_from(d).unwrap_or(u32::MAX))
        },
    )
}

/// Superpage windows whose reserved chunks a selection that comes up short
/// releases to the pool before it selects again ([`select`]): its pass over
/// the chain of windows, at most `free_pool::RESERVING_WINDOWS_MAX`, selects
/// again after each batch of this many, while a short draw of a chunk needs
/// one window's release at most. A turn's tail below NORMAL releases as many
/// ([`signal_pressure`]).
const RELEASE_WINDOWS: u32 = 8;

/// The kernel's `memory_split` as the pool's injected split.
fn split(cap: u64, offset: u64) -> Option<u64>
{
    syscall::memory_split(cap, offset).ok()
}

/// The kernel's part in a superpage window's release
/// (`free_pool::WindowCuts`): the splits of its run ([`split`]), and the map
/// of a part's head page as the arena's next page when no slot can file the
/// part. The map is made once, with no page-table funding: the funding
/// selects from the pool ([`fund_self_page_tables`]), and a release can run
/// inside a selection's pass ([`select_with`]).
struct Cuts;

// SAFETY: `map_arena_page` maps `cap` at the arena layout's address of page
// `pages()`, the next one, which nothing maps yet, and returns `true` only
// when the map succeeded; the arena never gives a carved page back, so the
// page holds slots for the arena's life.
unsafe impl WindowCuts<MappedSlots> for Cuts
{
    fn split(&mut self, cap: u64, offset: u64) -> Option<u64>
    {
        split(cap, offset)
    }

    fn map_arena_page(&mut self, arena: &free_pool::Arena<MappedSlots>, cap: u64) -> bool
    {
        let Some(va) = arena.store().layout.page_va(arena.pages())
        else
        {
            return false;
        };
        // SAFETY: `va` is arena page `pages()`, the next one, not yet mapped:
        // unmapped VA of memmgr's private zones, where no image, stack, or IPC
        // page lies, so the map changes nothing memmgr runs on.
        unsafe { syscall::mem_map(cap, self_aspace(), va, 0, 1, MAP_READ | MAP_WRITABLE) }.is_ok()
    }
}

/// The kernel's `memory_merge` as the pool's injected merge.
fn merge(parent: u64, tail: u64) -> bool
{
    syscall::memory_merge(parent, tail).is_ok()
}

/// Select runs for `want` pages (see `FreePool::select`), mapping a failure to
/// its `memmgr_errors` code. Every pool draw comes through here or, for a
/// demand fault on a machine of more than one node, through [`select_at`],
/// and both through [`select_with`], so a failed selection first drains the
/// receive threads' caches into the pool, when they hold a run, and selects
/// once more (services/memmgr/docs/memory-pool.md § Per-CPU caches), then
/// releases the runs reserved for superpage windows' chunks in one pass over
/// the chain of windows, [`RELEASE_WINDOWS`] windows at a time, the oldest
/// first, with a selection after each batch (§ Superpage windows), so no
/// reservation fails a draw the pool could meet, then rechecks the deferred
/// runs, unless this section of G already has, and, when one moved to the
/// pool, selects once more (§ Reclamation).
fn select(l: &mut MemLedger, want: u32, fit: Fit) -> Result<Grant, u64>
{
    select_with(l, |l| select_pooled(l, want, fit))
}

/// [`select`] for a demand fault's run, in the node order from class `home`,
/// the receiving thread's own (`free_pool::FreePool::select_near`), then
/// node-blind, when given on a machine of more than one node; otherwise
/// [`select`] itself, so a one-node machine's fault path adds only the node
/// count's test.
#[inline]
fn select_at(l: &mut MemLedger, want: u32, fit: Fit, home: Option<u16>) -> Result<Grant, u64>
{
    if NODES.load(Ordering::Relaxed) > 1
        && let Some(home) = home
    {
        return select_near_at(l, want, fit, home);
    }
    select(l, want, fit)
}

/// [`select_at`]'s selection in the node order from class `home`. Out of
/// line, so the one-node fault path keeps [`select`]'s code.
#[inline(never)]
fn select_near_at(l: &mut MemLedger, want: u32, fit: Fit, home: u16) -> Result<Grant, u64>
{
    select_with(l, |l| {
        l.pool
            .select_near(&mut l.arena, want, (home, home_order), split)
            .map_or_else(|| select_pooled(l, want, fit), Ok)
    })
}

/// The selection `pick` on the free pool as it stands, retried as [`select`]
/// describes when it fails.
#[inline]
fn select_with(
    l: &mut MemLedger,
    mut pick: impl FnMut(&mut MemLedger) -> Result<Grant, u64>,
) -> Result<Grant, u64>
{
    pick(l).or_else(|code| {
        // The receive threads' caches hold free runs the selection cannot
        // reach: drain them into the pool first (§ Per-CPU caches).
        if l.pool.listed_pages() > 0
        {
            l.pool.drain_caches(&mut l.arena);
            if let Ok(grant) = pick(l)
            {
                return Ok(grant);
            }
        }
        // The runs reserved for superpage windows' chunks are free runs the
        // selection cannot reach: release them, a batch of windows at a time
        // in one pass over the chain of windows, until it is met (§ Superpage
        // windows).
        if let Some(grant) = l.select_releasing(RELEASE_WINDOWS, &mut pick, Cuts)
        {
            return Ok(grant);
        }
        if recheck_deferred(l) == 0
        {
            return Err(code);
        }
        pick(l)
    })
}

/// One selection from the free pool as it stands.
fn select_pooled(l: &mut MemLedger, want: u32, fit: Fit) -> Result<Grant, u64>
{
    l.pool
        .select(&mut l.arena, want, fit, split)
        .map_err(select_error)
}

/// The `memmgr_errors` code of a failed selection.
fn select_error(e: SelectError) -> u64
{
    match e
    {
        SelectError::Contiguous => memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS,
        SelectError::BestEffort => memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT,
    }
}

/// Admit a charge of `pages` to the budget node of `rec`, beside `pending`
/// pages that left the pool for it uncharged, against the max of the node and
/// its ancestors and against the free pages outside `promised` less, for a
/// node outside the reserve, the growth floor: the system reserve and, while
/// chunks are swapped, the restore headroom (`free_pool::growth_floor`,
/// `free_pool::budget::admit`; services/memmgr/docs/memory-pool.md
/// § Distribution policy, § Commit). A refusal first rechecks the deferred
/// runs, unless this section of G already has, and, when one moved
/// to the pool, which releases its charge and adds free pages, admits once
/// more. Every charge to a process is admitted here, by [`admissible`] or by
/// [`admit_commit`] before its run leaves the pool: a grant here, a demand
/// fault's run in an uncommitted region by [`admissible`], a committed region
/// or its growth by [`admit_commit`], and a page-table donation to its address
/// space here, beside the demand run whose map needs it, unless a committed
/// region's reservation already carries it.
fn admit(l: &mut MemLedger, rec: NodeIdx, pages: u64, pending: u64) -> Result<(), ChargeError>
{
    let reserve = l.growth_floor(pool_total_pages());
    let r = l.admit(rec, pages, pending, reserve).or_else(|e| {
        if recheck_deferred(l) == 0
        {
            return Err(e);
        }
        l.admit(rec, pages, pending, reserve)
    });
    note_admission(
        l,
        rec,
        if r.is_ok()
        {
            0
        }
        else
        {
            pages.saturating_add(pending)
        },
    );
    r
}

/// Admit a grant of `pages` charged to the budget node `node` of a node
/// handle (`REQUEST_CHARGE_NODE`), as [`admit`] admits one to a record's:
/// against the max of the node and its ancestors and against the free pages
/// outside `promised` less, for a node outside the reserve, the growth floor
/// (`free_pool::Ledger::admit_node`), the deferred runs rechecked once on a
/// refusal. The node's chain is marked for the turn's limit check.
fn admit_node(l: &mut MemLedger, node: NodeIdx, pages: u64) -> Result<(), ChargeError>
{
    let reserve = l.growth_floor(pool_total_pages());
    let r = l.admit_node(node, pages, 0, reserve).or_else(|e| {
        if recheck_deferred(l) == 0
        {
            return Err(e);
        }
        l.admit_node(node, pages, 0, reserve)
    });
    note_limit_check(l, node, if r.is_ok() { 0 } else { pages });
    r
}

/// Admit the commitment `need` of a committed region of `rec`, or of its
/// growth (`free_pool::Ledger::admit_commit`): its data pages and page-table
/// reservation against the max of the budget node and its ancestors, and
/// those and its metadata bound against the free pages outside `promised`
/// less, for a node outside the reserve, the growth floor. A refusal
/// rechecks the deferred runs once, as [`admit`] does.
fn admit_commit(l: &mut MemLedger, rec: NodeIdx, need: CommitNeed) -> Result<(), ChargeError>
{
    let reserve = l.growth_floor(pool_total_pages());
    let r = l.admit_commit(rec, need, reserve).or_else(|e| {
        if recheck_deferred(l) == 0
        {
            return Err(e);
        }
        l.admit_commit(rec, need, reserve)
    });
    note_admission(l, rec, if r.is_ok() { 0 } else { need.charged() });
    r
}

/// Admit a region of `len` bytes, committed as `commit`, for `rec`
/// (`free_pool::Ledger::admit_region`): the metadata pages its slots add to
/// the budget node ([`region_meta`]), and a committed one's commitment as
/// [`admit_commit`] admits it. A refusal rechecks the deferred runs once, as
/// [`admit`] does.
fn admit_region(
    l: &mut MemLedger,
    rec: NodeIdx,
    len: u64,
    commit: Commit,
) -> Result<(), ChargeError>
{
    let reserve = l.growth_floor(pool_total_pages());
    let r = l.admit_region(rec, len, commit, reserve).or_else(|e| {
        if recheck_deferred(l) == 0
        {
            return Err(e);
        }
        l.admit_region(rec, len, commit, reserve)
    });
    let refused = match (r, commit)
    {
        (Ok(()), _) => 0,
        (Err(_), Commit::Committed) => grow_need(0, len)
            .charged()
            .saturating_add(region_meta(l, rec, commit)),
        (Err(_), Commit::Uncommitted) => region_meta(l, rec, commit),
    };
    note_admission(l, rec, refused);
    r
}

/// The metadata pages the slots of a region, committed as `commit`, add to
/// the budget node of `rec` (`free_pool::budget::meta_cost` of
/// `free_pool::region_slots`); 0 for no record.
fn region_meta(l: &MemLedger, rec: NodeIdx, commit: Commit) -> u64
{
    l.record(rec).map_or(0, |r| {
        free_pool::budget::meta_cost(&l.arena, r.budget, region_slots(commit))
    })
}

/// The most pages, up to `want`, that may be charged to the budget node of
/// `rec` (`free_pool::budget::admissible`): `want` clamped to the headroom
/// under the node's and its ancestors' max and, for a node outside the
/// reserve, to the free pages above the growth floor. When that falls short
/// of `want`, the deferred runs are rechecked first, as [`admit`] does.
fn admissible(l: &mut MemLedger, rec: NodeIdx, want: u64) -> Result<u64, ChargeError>
{
    let reserve = l.growth_floor(pool_total_pages());
    let mut r = l.admissible(rec, want, reserve);
    if r != Ok(want) && recheck_deferred(l) != 0
    {
        r = l.admissible(rec, want, reserve);
    }
    note_admission(l, rec, want.saturating_sub(r.unwrap_or(0)));
    r
}

/// Note an admission for the budget node of `rec`, of which `refused`
/// pages were refused (`0` for an admission that passed), so the turn's
/// end checks its chain for limit events. A refusal for want of free RAM
/// rather than of a max signals no node: each node is checked against its
/// own max ([`free_pool::budget::at_limit`]).
fn note_admission(l: &mut MemLedger, rec: NodeIdx, refused: u64)
{
    let Some(node) = l.record(rec).map(|r| r.budget)
    else
    {
        return;
    };
    note_limit_check(l, node, refused);
}

/// Mark the chain of the budget node `node` for this section's limit check,
/// with `refused` pages refused at it ([`SectionState::note_limit`]).
fn note_limit_check(l: &mut MemLedger, node: NodeIdx, refused: u64)
{
    l.section.note_limit(node, refused);
}

/// Send the limit event of each node on the chain this section of a turn
/// marked ([`note_limit_check`]) that is at its max or whose max refused the
/// section's charge, to its registered Notification
/// (services/memmgr/docs/memory-pool.md § Distribution policy). Run at the
/// end of every section ([`release_for`]), so a charge that brings a subtree
/// to its max, a refused charge, and a max set at or below the usage each
/// signal once. A send never blocks; one that fails (a cap the holder revoked)
/// is dropped.
fn signal_limits(l: &mut MemLedger)
{
    let Some((node, refused)) = l.section.take_limit_mark()
    else
    {
        return;
    };
    l.for_each_limit(node, refused, |cap, bits| {
        let _ = syscall::notification_send(cap, bits);
    });
}

// ── Deferred reclamation ─────────────────────────────────────────────────────

/// Deferred runs one recheck checks ([`recheck_deferred`]). With
/// [`DEFERRED_RECHECK_WINDOWS`] it bounds the work of a section's one recheck
/// under G, which every process's requests share. A tuning value that bounds no
/// capacity: a run not pooled goes to the back of the list, so successive
/// rechecks visit every run in turn.
const DEFERRED_RECHECK_BATCH: u64 = 64;

/// Mapping-count windows (`CAP_INFO_MEMORY_MAPPINGS`, up to
/// `CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES` pages each) one recheck spends
/// ([`recheck_deferred`]). Once they are spent the recheck stops, leaving the
/// runs behind at the head for the next one; the run that spends the last of
/// them is still read whole, so a run larger than the budget is checked when
/// it reaches the head. A tuning value that bounds no capacity.
const DEFERRED_RECHECK_WINDOWS: u64 = 256;

/// Steps of one batch of a teardown: a `PROCESS_DIED` call's
/// ([`handle_process_died`]), or a turn's retire step's ([`retire_step`]).
/// A step drops a handle state, a registration or a region of a dead process,
/// with a few cap reads; takes a frame of it back, with one quiescence check
/// and one pool insert; cuts one chunk of its region, with one of each per
/// run, at most `DEMAND_CHUNK_PAGES`; or sends one holder its donation-end
/// Notification. With [`TEARDOWN_WINDOWS`] it bounds a batch's hold of G
/// whatever the process held (docs/limits.md § memmgr). A step that
/// queues a memory object for retirement ends the batch, and the turn's
/// retire step retires that one object whole ([`OBJECT_WHOLE`]). It bounds
/// as well the revokes a `PROCESS_DIED` call makes, with no lock held, before
/// its batch ([`revoke_owed`]). A tuning value that bounds no capacity:
/// each batch takes from the head of its lists, and the next goes on there.
const TEARDOWN_STEPS: u64 = 64;

/// Mapping-count windows the quiescence checks of one batch of a teardown
/// may spend ([`TEARDOWN_STEPS`]); the step that spends the last of them is
/// still made whole, as a recheck's ([`DEFERRED_RECHECK_WINDOWS`]). A tuning
/// value that bounds no capacity.
const TEARDOWN_WINDOWS: u64 = 256;

/// The budget of one batch of a teardown.
const TEARDOWN_BATCH: TeardownBudget = TeardownBudget {
    steps: TEARDOWN_STEPS,
    cost: TEARDOWN_WINDOWS,
};

/// The budget of the retirement of the memory objects a turn queued
/// ([`retire_step`]): whole, since a turn queues one object at most, and an
/// object holds at most `SEAL_OBJECT_MAX_GRANTS` runs.
const OBJECT_WHOLE: TeardownBudget = TeardownBudget {
    steps: u64::MAX,
    cost: u64::MAX,
};

/// The mapping-count windows a quiescence check of `run` reads
/// ([`unmapped`]): the cost unit of a recheck's and a teardown's budget.
fn run_windows(run: &FreeRun) -> u64
{
    run.page_count
        .div_ceil(syscall::CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES)
}

/// Whether no process but memmgr can still reach the frame `run` names
/// through a capability, a kernel object, or a user mapping
/// (services/memmgr/docs/memory-pool.md § Reclamation): memmgr's retained
/// cap is the only reference to its Memory object (no other capability to
/// it, no retype lease, no donation), still covers every page memmgr granted,
/// has no byte retyped (`available_bytes == size`), and no address space maps
/// any page of it. The sole-reference answer is read first: once true it stays
/// true, since no one else holds a capability through which to add a
/// reference or a mapping, so the later reads cannot be raced. A query that
/// fails answers no, so the run waits rather than joining the pool.
fn quiescent(run: &FreeRun) -> bool
{
    held_alone(run) && unmapped(run.cap_slot, run.page_count)
}

/// The reads of [`quiescent`] before the mappings: memmgr's cap in `run` is
/// the only reference to its Memory object, covers the run's pages, and has
/// no byte retyped. A run that passes is one the kernel merges with an
/// adjacent sibling run of the same rights; a query that fails answers no.
fn held_alone(run: &FreeRun) -> bool
{
    let Some(bytes) = run.page_count.checked_mul(PAGE_SIZE)
    else
    {
        return false;
    };
    syscall::cap_info(run.cap_slot, syscall::CAP_INFO_SOLE_REFERENCE) == Ok(1)
        && syscall::cap_info(run.cap_slot, syscall::CAP_INFO_MEMORY_SIZE) == Ok(bytes)
        && syscall::cap_info(run.cap_slot, syscall::CAP_INFO_MEMORY_AVAILABLE) == Ok(bytes)
}

/// Whether no address space maps any of the first `pages` pages of the
/// Memory region `cap` names, read window by window
/// (`CAP_INFO_MEMORY_MAPPINGS`).
fn unmapped(cap: u64, pages: u64) -> bool
{
    let mut first = 0;
    while first < pages
    {
        // The loop condition keeps `first` below `pages`.
        let window = pages
            .saturating_sub(first)
            .min(syscall::CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES);
        if syscall::cap_info_memory_mappings(cap, first, window) != Ok(0)
        {
            return false;
        }
        // `window` is at most `pages - first`, so `first` stays within `pages`.
        first = first.saturating_add(window);
    }
    true
}

/// Start a section of a turn, when G is taken exclusive: its first
/// [`recheck_deferred`] runs ([`SectionState::begin`]). A section is one
/// exclusive hold of G ([`lock_ledger`], [`release_for`]): a turn's
/// handling of its message, or a step of its tail after a reply was sent, or
/// the top-up before a failed receive's retry. A handler's own recheck
/// therefore comes first in its section, and the top-up before a failed
/// receive's retry can recheck. A shared hold of G has no section state: a
/// path that holds G shared keeps its own marks.
fn begin_section(l: &mut MemLedger)
{
    l.section.begin();
}

/// Move the deferred runs that have become [`quiescent`] to the free pool:
/// at most [`DEFERRED_RECHECK_BATCH`] runs and [`DEFERRED_RECHECK_WINDOWS`]
/// mapping windows (plus the rest of the run that crosses them), and only
/// the first time in a section of a turn ([`begin_section`]), so the
/// rechecks of one hold of G, which every other receive thread may wait on,
/// are bounded whatever number of its selections fail. Returns the pages
/// moved.
fn recheck_deferred(l: &mut MemLedger) -> u64
{
    if !l.section.take_recheck()
    {
        return 0;
    }
    let budget = RecheckBudget {
        runs: DEFERRED_RECHECK_BATCH,
        cost: DEFERRED_RECHECK_WINDOWS,
    };
    l.recheck_deferred(budget, run_windows, quiescent)
}

/// Free arena slots held back from every allocation but the last-resort
/// pool returns ([`return_taken`], and [`insert_run`] when it cannot carve a
/// page), set as the arena's reserve at boot. A growth path that takes a run
/// and cannot use it returns the run while the arena may be full; at most one
/// such return per growth attempt needs a slot (a nested page-table funding
/// return merges back into its split remainder or reuses the node its own
/// take freed), so one slot covers it. Every other allocation sees the arena
/// as full before the reserve and grows it.
const ARENA_RETURN_RESERVE: u64 = 1;

/// Return `run` to the pool through the arena's reserve: the last resort
/// once growth is ruled out. When even the reserve is spent, the run stays
/// owned and counted in `pool_total` but out of circulation, and is counted
/// stranded (`free_pool::Ledger::file_last`).
fn push_last_resort(l: &mut MemLedger, run: FreeRun)
{
    l.file_last(run);
}

/// Hand one selected entry back to the pool without growing the arena (the
/// callers run when the arena may have no free slot): first merged back into
/// the remainder of the split that produced it, which needs no slot and so
/// leaves a slot an enclosing take freed for that take's own return; else
/// into a free slot, the reserve included ([`push_last_resort`]).
fn return_taken(l: &mut MemLedger, cap_slot: u64, pages: u32, phys_base: u64)
{
    let run = FreeRun {
        cap_slot,
        page_count: u64::from(pages),
        phys_base,
    };
    push_last_resort(l, run);
}

/// Pool pages one page-table top-up donates, to memmgr's own address space or
/// to a client's. A donation can keep one page for the kernel's donation
/// bookkeeping, so a top-up is never a single page.
const ASPACE_TOPUP_PAGES: u32 = 4;

/// The smallest donation [`fund_client_page_tables`] makes to a client's
/// page-table pool, when [`ASPACE_TOPUP_PAGES`] is not free or not admitted,
/// and the donation a committed region's fault draws from its reservation
/// (`free_pool::PT_DONATION_PAGES`).
const CLIENT_TOPUP_MIN_PAGES: u32 = 2;
const _: () = assert!(CLIENT_TOPUP_MIN_PAGES as u64 == PT_DONATION_PAGES);

/// Page-table top-ups one leaf-table window of a map attempts before giving
/// up. memmgr makes its own maps ([`map_self`]) and a demand chunk's map into
/// a client ([`map_client_chunk`]) one leaf-table window at a time
/// (`free_pool::leaf_windows`), so the bound holds per window, whatever the
/// map's length. A window needs at most one new page table for each level
/// below the root, four under 5-level paging and Sv57, and a top-up adds at
/// least one, so the rounds fund a window while the pool can spare the pages.
/// The bound stays for the map they do not cure: the kernel also refuses a map
/// with `OutOfMemory` for a frame already named by 2^31 - 1 mappings, and a
/// thread of a client can take the pages a top-up gave its address space
/// before the next round maps. Unbounded, memmgr would turn its free pool into
/// page tables no map uses; the window that fails ends its map, so a failed
/// map costs at most this many top-ups (services/memmgr/docs/memory-pool.md
/// § Metadata Arena).
const PT_FUND_ROUNDS: u32 = 4;

/// Fund memmgr's own page-table growth pool from its free pool: donate a
/// contiguous run of [`ASPACE_TOPUP_PAGES`] (or two pages when no such run is
/// free) with augment-mode `cap_create_aspace` against its own `AddressSpace`,
/// then delete the frame's cap (the donation holds its own reference). The
/// pages leave the pool for good and stay in `pool_total` as memmgr-owned
/// metadata. A refused donation returns the run to the pool.
fn fund_self_page_tables(l: &mut MemLedger) -> bool
{
    let Ok(grant) =
        select(l, ASPACE_TOPUP_PAGES, Fit::Contiguous).or_else(|_| select(l, 2, Fit::Contiguous))
    else
    {
        return false;
    };
    let (outer, pages, phys) = grant.entries[0];
    if syscall::cap_create_aspace(outer, self_aspace(), u64::from(pages)).is_ok()
    {
        l.add_own_pages(u64::from(pages));
        let _ = syscall::cap_delete(outer);
        return true;
    }
    return_taken(l, outer, pages, phys);
    false
}

/// Map `pages` pages of the Memory cap `cap`, from its page `offset`,
/// read-write at `va` in memmgr's own address space, one leaf-table window at
/// a time (`free_pool::leaf_windows`), funding each window's page tables from
/// the pool when the kernel reports the page-table pool exhausted, at most
/// [`PT_FUND_ROUNDS`] times a window, so a span of any length maps while the
/// pool can spare its page tables. Returns the error of the window's last map
/// otherwise; a map that fails leaves none of the span mapped.
///
/// # Safety
/// `[va, va + pages * PAGE_SIZE)` MUST be unmapped VA of memmgr's private
/// zones (the zone map above), where no image, stack, or IPC page lies.
unsafe fn map_self(l: &mut MemLedger, cap: u64, va: u64, offset: u64, pages: u64)
-> Result<(), i64>
{
    // SAFETY: the caller's contract is `map_self_with`'s.
    unsafe { map_self_with(l, cap, va, offset, pages, MAP_READ | MAP_WRITABLE) }
}

/// [`map_self`] with the map flags `flags`: `MAP_READ` alone maps a cap
/// without the write right, a swap service's buffer memmgr only reads.
///
/// # Safety
/// As [`map_self`].
unsafe fn map_self_with(
    l: &mut MemLedger,
    cap: u64,
    va: u64,
    offset: u64,
    pages: u64,
    flags: u64,
) -> Result<(), i64>
{
    for (first, count) in leaf_windows(va, pages)
    {
        let at = va.saturating_add(first.saturating_mul(PAGE_SIZE));
        // SAFETY: the window lies in the caller's span, which the caller's
        // contract makes unmapped VA of memmgr's private zones.
        let mapped =
            unsafe { map_self_window(l, cap, at, offset.saturating_add(first), count, flags) };
        if let Err(e) = mapped
        {
            // The windows before this one are mapped, and so are this one's
            // pages before the one whose page table the kernel could not
            // allocate: unmap them all, so a failed map leaves the span
            // unmapped. The unmap checks only what the map checked of the
            // same VA and address space, so it holds wherever a page mapped.
            // SAFETY: the span is the caller's, where nothing memmgr runs on
            // lies.
            let _ = unsafe { syscall::mem_unmap(self_aspace(), va, first.saturating_add(count)) };
            return Err(e);
        }
    }
    Ok(())
}

/// Map one leaf-table window of [`map_self_with`]'s span: `pages` pages of
/// `cap` from its page `offset` at `va` with `flags`, funding memmgr's page
/// tables ([`fund_self_page_tables`]) and mapping again while the kernel
/// reports the page-table pool exhausted, at most [`PT_FUND_ROUNDS`] times. A
/// map made again maps the pages an earlier attempt mapped in place: the
/// kernel replaces a page's leaf with the same one
/// (`LeafPiece::map_page`). Returns the last map's error otherwise,
/// which can leave the window's first pages mapped.
///
/// # Safety
/// As [`map_self`], for the window.
unsafe fn map_self_window(
    l: &mut MemLedger,
    cap: u64,
    va: u64,
    offset: u64,
    pages: u64,
    flags: u64,
) -> Result<(), i64>
{
    let mut rounds: u32 = 0;
    loop
    {
        // SAFETY: the caller's contract makes the window unmapped VA of
        // memmgr's private zones, apart from the pages an earlier attempt
        // mapped to the same frames, so the map changes nothing memmgr runs on.
        let Err(e) = (unsafe { syscall::mem_map(cap, self_aspace(), va, offset, pages, flags) })
        else
        {
            return Ok(());
        };
        if e != SyscallError::OutOfMemory as i64
            || rounds == PT_FUND_ROUNDS
            || !fund_self_page_tables(l)
        {
            return Err(e);
        }
        rounds = rounds.saturating_add(1);
    }
}

/// Map the one-page Memory cap `cap` read-write at `va` in memmgr's own
/// address space ([`map_self`]).
///
/// # Safety
/// `va` MUST be the next unmapped page of the arena layout or of the index
/// window: a page of memmgr's private zones (the zone map above) that nothing
/// maps yet and where no image, stack, or IPC page lies.
unsafe fn map_self_page(l: &mut MemLedger, cap: u64, va: u64) -> bool
{
    // SAFETY: the caller's contract is `map_self`'s for the one page.
    unsafe { map_self(l, cap, va, 0, 1) }.is_ok()
}

/// Zero the `pages` pages of the run `cap` names before it leaves memmgr, a
/// grant entry, a demand run or a zero frame (services/memmgr/docs/
/// memory-pool.md § Frame contents): the kernel zeroes them through its direct
/// map (`SYS_MEMORY_ZERO`), so memmgr maps nothing. Every hand-out that does
/// not write the run whole passes through here, so no frame reaches a process
/// with what an earlier owner, or the kernel, left in it, whatever path
/// returned it to the pool. Returns the error of the call that failed; the run
/// is then not all clear, and the caller keeps it from the requester.
fn zero_run(cap: u64, pages: u64) -> Result<(), i64>
{
    // SAFETY: `cap` names a run taken from the free pool, whose frames
    // memmgr maps nowhere in its own address space: no pooled run is an arena
    // page or mapped at a window, which every use leaves unmapped. The zero
    // changes no memory memmgr reads.
    unsafe { syscall::memory_zero(cap, 0, pages) }
}

/// Zero the pages of the run `frame` describes, as [`zero_run`] does, from
/// its first page in its cap: a chunk's part of its superpage window's run
/// `W` lies at an offset in `W`'s cap ([`FrameDesc::cap_offset`];
/// services/memmgr/docs/memory-pool.md § Superpage windows).
fn zero_frame(frame: &FrameDesc) -> Result<(), i64>
{
    // SAFETY: as in [`zero_run`]: the frame's pages are a run taken from the
    // free pool or a window's run, which memmgr maps nowhere in its own
    // address space.
    unsafe {
        syscall::memory_zero(
            frame.cap_slot,
            frame.cap_offset(),
            u64::from(frame.page_count),
        )
    }
}

/// Write the pages of `src` into `cap` from its page `offset`, through the
/// kernel (`SYS_MEMORY_WRITE`), which reads them from memmgr's own address
/// space: memmgr maps no frame to write it (services/memmgr/docs/memory-pool.md
/// § Frame contents). `src` is page-aligned and whole pages long, as the call
/// reads, else `InvalidArgument` with nothing written. Each source memmgr
/// writes from is its own mapped memory (a chunk buffer, the disk tier's
/// buffer, a slot's output), so the call refuses a source only
/// on a defect of memmgr's, which the caller's failure path answers.
///
/// # Safety
/// No frame of `cap`'s range is mapped in memmgr's own address space: the
/// write would change memory memmgr reads under it.
///
/// # Errors
/// The kernel's error code (`SYS_MEMORY_WRITE`), the pages before the
/// failing one written.
unsafe fn write_pages(cap: u64, offset: u64, src: &[u8]) -> Result<(), i64>
{
    let va = src.as_ptr() as u64;
    if !va.is_multiple_of(PAGE_SIZE) || !(src.len() as u64).is_multiple_of(PAGE_SIZE)
    {
        return Err(SyscallError::InvalidArgument as i64);
    }
    // SAFETY: the caller's contract maps no page of the range in memmgr's
    // address space, so the write changes no memory memmgr reads; `src` is
    // borrowed for the call, so its pages stay mapped while the kernel reads
    // them.
    unsafe { syscall::memory_write(cap, offset, src.len() as u64 / PAGE_SIZE, va) }
}

/// Map one pool frame as the next arena page and carve it into free slots.
/// Returns `false` if the pool cannot spare a page, both arena zones are
/// spent, or the map fails. The page's address is read after the selection,
/// which can itself grow the arena (`Cuts::map_arena_page`, when a released
/// window's part is filed).
fn arena_grow(l: &mut MemLedger) -> bool
{
    let Ok(grant) = select(l, 1, Fit::Contiguous)
    else
    {
        return false;
    };
    let (outer, _, phys) = grant.entries[0];
    let Some(va) = l.arena.store().layout.page_va(l.arena.pages())
    else
    {
        return_taken(l, outer, 1, phys);
        return false;
    };
    // SAFETY: `va` is arena page `pages()`, the next one, read after the
    // selection that could map one, so not yet mapped.
    if !unsafe { map_self_page(l, outer, va) }
    {
        return_taken(l, outer, 1, phys);
        return false;
    }
    // SAFETY: page `pages()` of the arena layout is now mapped read-write at
    // `va` and is used by nothing but the arena.
    unsafe { l.arena.add_page() };
    true
}

/// Grow the arena until `n` slots outside its reserve are free. `false` when
/// it cannot (RAM exhausted or the arena's zones spent). A growth for a fault
/// in a committed region goes through [`ensure_committed_slots`] instead.
fn ensure_slots(l: &mut MemLedger, n: u64) -> bool
{
    l.ensure_slots(n, None, arena_grow)
}

/// [`ensure_slots`] for the metadata of the region `committed`, when it is a
/// committed region: the pool pages the growth takes are drawn from the
/// region's metadata bound, which `promised` already counts
/// (`free_pool::Ledger::ensure_slots`; services/memmgr/docs/memory-pool.md
/// § Commit).
fn ensure_committed_slots(l: &mut MemLedger, n: u64, committed: Option<NodeIdx>) -> bool
{
    l.ensure_slots(n, committed, arena_grow)
}

/// Give the process index another page of buckets when it wants one and its
/// window has room. A refused growth past the first page only lengthens
/// chains; with no page at all, `insert_process` refuses.
fn ensure_index(l: &mut MemLedger)
{
    if !l.index.wants_page()
    {
        return;
    }
    let va = PROCESS_INDEX_VA.saturating_add(l.index.pages().saturating_mul(PAGE_SIZE));
    if va >= PROCESS_INDEX_END
    {
        return;
    }
    let Ok(grant) = select(l, 1, Fit::Contiguous)
    else
    {
        return;
    };
    let (outer, _, phys) = grant.entries[0];
    // SAFETY: `va` is index page `pages()`, the next one, below the end of
    // the index's window, and not yet mapped.
    if unsafe { map_self_page(l, outer, va) }
    {
        // SAFETY: index page `pages()` is now mapped read-write at `va` and
        // is used by nothing but the index.
        unsafe { l.index.add_page(&mut l.arena) };
    }
    else
    {
        return_taken(l, outer, 1, phys);
    }
}

/// Return `run` to the free pool. When the arena has no free slot outside its
/// reserve and the pool cannot fund an arena page, the arena page is carved
/// from the front of `run` itself (all of it, for a one-page run). This is
/// also how the first ingested run seeds the arena, before the pool holds
/// anything. When that carve fails (both arena zones spent, the split of the
/// run's first page refused, or the self-map failing), the run goes into the
/// arena's reserve ([`push_last_resort`]); when the split cannot be merged
/// back, the remainder takes the reserve before the head page. Only with the
/// reserve spent does a run stay owned and counted in `pool_total` but out of
/// circulation.
fn insert_run(l: &mut MemLedger, run: FreeRun)
{
    if ensure_slots(l, 1)
    {
        let _ = l.pool.push(&mut l.arena, run);
        return;
    }
    let Some(va) = l.arena.store().layout.page_va(l.arena.pages())
    else
    {
        push_last_resort(l, run);
        return;
    };
    let rest = if run.page_count > 1
    {
        let Some(tail) = split(run.cap_slot, PAGE_SIZE)
        else
        {
            push_last_resort(l, run);
            return;
        };
        Some(FreeRun {
            cap_slot: tail,
            page_count: run.page_count.saturating_sub(1),
            phys_base: run.phys_base.saturating_add(PAGE_SIZE),
        })
    }
    else
    {
        None
    };
    // SAFETY: `va` is arena page `pages()`, the next one, not yet mapped.
    if !unsafe { map_self_page(l, run.cap_slot, va) }
    {
        match rest
        {
            Some(rest) if merge(run.cap_slot, rest.cap_slot) => push_last_resort(l, run),
            Some(rest) =>
            {
                // The remainder first: it is never smaller than the one-page
                // head, so with one reserve slot left it is the one kept in
                // circulation.
                push_last_resort(l, rest);
                push_last_resort(
                    l,
                    FreeRun {
                        page_count: 1,
                        ..run
                    },
                );
            }
            None => push_last_resort(l, run),
        }
        return;
    }
    // SAFETY: page `pages()` of the arena layout is now mapped read-write at
    // `va` and is used by nothing but the arena.
    unsafe { l.arena.add_page() };
    if let Some(rest) = rest
    {
        let _ = l.pool.push(&mut l.arena, rest);
    }
}

/// Mint a fresh memmgr-minted process-identity badge: a client badge (kind 0)
/// carrying `rights` (`memmgr_labels::PHYS_CLASS` for a phys-class process and
/// `memmgr_labels::POOL_STATUS` for one registered with
/// `memmgr_labels::REGISTER_POOL_STATUS`, no other right) over 48 bits drawn
/// from the kernel entropy pool, so no process badge is a node or object
/// handle, redrawn off every key in use and off identity 0, which the swap
/// authority's badge carries. The reserved records `MEMMGR_SELF_BADGE` and
/// `INIT_SELF_BADGE` are of kind 15, which no draw produces. Random rather than
/// monotonic so the process-registration count it would otherwise leak across
/// the `REGISTER_PROCESS` boundary stays unguessable. Returns `None` if the
/// entropy draw fails (a kernel-contract violation). The 48-bit identity field
/// (`ipc::badge`) holds far more badges than live records, so a draw that
/// aliases a live badge is redrawn.
fn mint_process_badge(l: &MemLedger, rights: Rights) -> Option<u64>
{
    loop
    {
        let b = Badge::with_identity_bits(Kind::CLIENT, rights, syscall::random_u64().ok()?);
        if b.identity() != 0 && !l.key_in_use(b.raw())
        {
            return Some(b.raw());
        }
    }
}

/// Draw the key of a new full node handle: a badge of kind
/// [`memmgr_labels::NODE_HANDLE`] carrying every node handle right
/// ([`memmgr_labels::NODE_HANDLE_RIGHTS`]) over random bits
/// ([`mint_handle_key`]).
fn mint_node_key(l: &MemLedger) -> Option<u64>
{
    mint_handle_key(
        l,
        memmgr_labels::NODE_HANDLE,
        memmgr_labels::NODE_HANDLE_RIGHTS,
    )
}

/// Draw the key of a new object handle: a badge of kind
/// [`memmgr_labels::OBJECT_HANDLE`] with no rights over random bits
/// ([`mint_handle_key`]).
fn mint_object_key(l: &MemLedger) -> Option<u64>
{
    mint_handle_key(l, memmgr_labels::OBJECT_HANDLE, Rights::NONE)
}

/// Draw a handle's key: a badge of `kind` carrying `rights` over 48 random
/// bits, redrawn until no record, handle state or memory object is keyed by
/// it. Random, as a process badge is, so a key reveals nothing of how many
/// nodes or objects exist. `None` if the entropy draw fails.
fn mint_handle_key(l: &MemLedger, kind: Kind, rights: Rights) -> Option<u64>
{
    loop
    {
        let k = Badge::with_identity_bits(kind, rights, syscall::random_u64().ok()?).raw();
        if !l.key_in_use(k)
        {
            return Some(k);
        }
    }
}

/// Whether `badge` marks a phys-class process: one `REGISTER_PROCESS`
/// registered with `memmgr_labels::REGISTER_PHYS_CLASS` (devmgr and the IOMMU
/// drivers), whose client badge carries `memmgr_labels::PHYS_CLASS`. Its
/// grants keep `RIGHTS_MEM_PHYS` (`grant_rights`). The kernel stamps the
/// badge on the caller's SEND cap, so no caller can set it.
fn is_phys_class(badge: u64) -> bool
{
    Badge::from_raw(badge).grants(Kind::CLIENT, memmgr_labels::PHYS_CLASS)
}

// ── Bootstrap protocol ───────────────────────────────────────────────────────
//
// The init → memmgr bootstrap payload layout (round caps + data words and the
// auxiliary phys-table page) is defined in `ipc::memmgr_bootstrap`. memmgr
// reads the free RAM caps' slot range from the data words and, from the
// phys-table page, the kernel's RAM facts plus the in-use bootstrap arenas
// (memmgr's, procmgr's, and init's own backing). The arenas are recorded
// against per-owner process records so `pool_total` spans every page of RAM
// memmgr owns, not only the free runs and reap donations.

/// Reserved process-table badge for memmgr's own bootstrap-backing record.
/// It is of kind 15, and `mint_process_badge` draws kind 0 badges alone, so
/// no `REGISTER_PROCESS` caller can ever be assigned it.
const MEMMGR_SELF_BADGE: u64 = u64::MAX;

/// Reserved process-table badge for init's orphaned bootstrap-backing record.
/// init exits at reap, so no live process owns its arena; its pages stay
/// parked and accounted here. Like `MEMMGR_SELF_BADGE`, of a kind
/// `mint_process_badge` never draws, so no minted badge can collide.
const INIT_SELF_BADGE: u64 = u64::MAX - 1;
const _: () = assert!(
    Badge::from_raw(MEMMGR_SELF_BADGE).kind().code() == 15
        && Badge::from_raw(INIT_SELF_BADGE).kind().code() == 15
);

/// One in-use bootstrap arena delivered by init: a Memory cap covering a
/// tier-1 service's whole backing (retype slabs + offset-mapped pages),
/// recorded as a backing frame against the owning service's record so its
/// pages count toward `pool_total`.
#[derive(Clone, Copy, Default)]
struct BootInUse
{
    cap_slot: u64,
    page_count: u32,
    phys_base: u64,
    kind: u64,
}

struct InitBootstrap
{
    service_ep: u64,
    procmgr_badge: u64,
    memory_base: u64,
    memory_count: u64,
    // Cannot fill: init forwards one arena each for memmgr, procmgr and
    // itself, one under `MAX_IN_USE`.
    in_use: [BootInUse; ipc::memmgr_bootstrap::MAX_IN_USE],
    in_use_count: usize,
    system_ram_bytes: u64,
    kernel_reserved_bytes: u64,
    /// memmgr's own `CSpace`, whose used slots `QUERY_POOL_STATUS` reports.
    self_cspace: u64,
}

fn bootstrap_from_init(
    creator_ep: u64,
    self_aspace_cap: u64,
    self_cspace: u64,
    ipc_buf: *mut u64,
) -> Option<InitBootstrap>
{
    use ipc::memmgr_bootstrap as mb;

    if creator_ep == 0
    {
        return None;
    }
    // SAFETY: caller passes the registered IPC buffer page.
    let round = unsafe { ipc::bootstrap::request_round(creator_ep, ipc_buf) }.ok()?;
    if round.cap_count < 2 || round.data_words < 3 || !round.done
    {
        return None;
    }

    // Map the phys-table memory cap at a per-boot drawn scratch VA (ASLR,
    // #39; degrades to the deterministic default on a failed draw).
    let phys_table_va =
        match syscall::random_u64()
        {
            Ok(r) => PHYS_TABLE_TEMP_VA
                .saturating_add((r & ((1 << PHYS_TABLE_TEMP_SLOTS_LOG2) - 1)) << 12),
            Err(_) => PHYS_TABLE_TEMP_VA,
        };
    let phys_table_cap = round.caps[1];
    // SAFETY: `phys_table_va` lies in memmgr's private phys-table scratch
    // window, which nothing else maps and where no image, stack, or IPC page
    // lies (the zone map above).
    if unsafe {
        syscall::mem_map(
            phys_table_cap,
            self_aspace_cap,
            phys_table_va,
            0,
            1,
            syscall::MAP_FROM_CAP,
        )
    }
    .is_err()
    {
        return None;
    }
    // phys_table_va is mapped RO, one page, page-aligned (4 KiB), so
    // u64 alignment is satisfied.
    let phys_ptr = phys_table_va as *const u64;

    // Read the in-use bootstrap arenas from the phys-table page's in-use
    // section.
    // SAFETY: IN_USE_COUNT_IDX is within the mapped 4 KiB page.
    let in_use_count_word = unsafe { phys_ptr.add(mb::IN_USE_COUNT_IDX) };
    // SAFETY: `in_use_count_word` is a word of the page mapped above.
    let in_use_count =
        (unsafe { core::ptr::read_volatile(in_use_count_word) } as usize).min(mb::MAX_IN_USE);
    let mut in_use = [BootInUse::default(); mb::MAX_IN_USE];
    for (i, entry) in in_use.iter_mut().enumerate().take(in_use_count)
    {
        let base = mb::IN_USE_BASE_IDX.saturating_add(i.saturating_mul(mb::IN_USE_WORDS));
        // Each offset below is at most base + 3 < IN_USE_BASE_IDX + MAX_IN_USE *
        // IN_USE_WORDS, within the mapped page; each read is of that word of
        // the page mapped above.
        // SAFETY: the offset `base` lies within the page (above).
        let cap_slot_word = unsafe { phys_ptr.add(base) };
        // SAFETY: `cap_slot_word` is a word of the mapped page.
        let cap_slot = unsafe { core::ptr::read_volatile(cap_slot_word) };
        // SAFETY: the offset `base + 1` lies within the page (above).
        let page_count_word = unsafe { phys_ptr.add(base.saturating_add(1)) };
        // SAFETY: `page_count_word` is a word of the mapped page.
        let page_count = unsafe { core::ptr::read_volatile(page_count_word) };
        // SAFETY: the offset `base + 2` lies within the page (above).
        let phys_base_word = unsafe { phys_ptr.add(base.saturating_add(2)) };
        // SAFETY: `phys_base_word` is a word of the mapped page.
        let phys_base = unsafe { core::ptr::read_volatile(phys_base_word) };
        // SAFETY: the offset `base + 3` lies within the page (above).
        let kind_word = unsafe { phys_ptr.add(base.saturating_add(3)) };
        // SAFETY: `kind_word` is a word of the mapped page.
        let kind = unsafe { core::ptr::read_volatile(kind_word) };
        *entry = BootInUse {
            cap_slot,
            page_count: u32::try_from(page_count).unwrap_or(0),
            phys_base,
            kind,
        };
    }

    // The kernel's immutable RAM-accounting facts, written by init at fixed
    // phys-table indices. They form the left side of the all-RAM-accounted
    // identity (`system_ram == kernel_reserved + pool_total`) surfaced via
    // `QUERY_POOL_STATUS`.
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every read is of a word of the phys-table page at a constant index, which is \
                  mapped above"
    )]
    // SAFETY: both indices are within the mapped 4 KiB page.
    let (system_ram_bytes, kernel_reserved_bytes) = unsafe {
        (
            core::ptr::read_volatile(phys_ptr.add(mb::FACTS_SYSTEM_RAM_IDX)),
            core::ptr::read_volatile(phys_ptr.add(mb::FACTS_KERNEL_RESERVED_IDX)),
        )
    };

    // SAFETY: the same scratch page, read above only through raw volatile
    // reads; no Rust reference into it is live.
    let _ = unsafe { syscall::mem_unmap(self_aspace_cap, phys_table_va, 1) };
    let _ = syscall::cap_delete(phys_table_cap);

    // procmgr's badge is a process badge, a client badge with no rights: the
    // phys-class right would keep `RIGHTS_MEM_PHYS` on procmgr's own grants
    // (`grant_rights`), and another kind would make it a handle the
    // procmgr-only labels are refused on, so init mints it of kind 0 with no
    // rights and memmgr refuses the bootstrap otherwise.
    let procmgr_badge = Badge::new(Kind::CLIENT, Rights::NONE, round.data[2])?.raw();

    Some(InitBootstrap {
        service_ep: round.caps[0],
        procmgr_badge,
        memory_base: round.data[0],
        memory_count: round.data[1],
        in_use,
        in_use_count,
        system_ram_bytes,
        kernel_reserved_bytes,
        self_cspace,
    })
}

// ── IPC handlers ─────────────────────────────────────────────────────────────

/// Derive an inner copy of the outer cap to hand to the caller badged
/// `badge`. The outer cap (`outer_slot`) stays in memmgr's `CSpace` as the
/// per-process tracking anchor; the inner derivation (returned) is what gets
/// transferred in the grant's reply.
///
/// Every right but `RIGHTS_MEM_PHYS` passes, so the caller can in turn derive
/// RW/RX/R-only variants for distinct page mappings (procmgr's ELF loader
/// covers all three); restricting to `RIGHTS_MEM_MAP_RW` here would silently
/// break executable-segment maps, since `cap_derive` only narrows rights.
/// `RIGHTS_MEM_PHYS` passes only to a phys-class caller (devmgr and the IOMMU
/// drivers, `grant_rights`).
fn derive_for_caller(outer_slot: u64, badge: u64) -> Option<u64>
{
    syscall::cap_derive(outer_slot, grant_rights(badge)).ok()
}

/// The rights mask of a grant to the caller badged `badge`: everything for a
/// phys-class badge, everything but `RIGHTS_MEM_PHYS` otherwise
/// (services/memmgr/docs/ipc-interface.md § Label 1).
fn grant_rights(badge: u64) -> u64
{
    if is_phys_class(badge)
    {
        syscall::RIGHTS_ALL
    }
    else
    {
        syscall::RIGHTS_ALL & !syscall::RIGHTS_MEM_PHYS
    }
}

/// The most pages one `REQUEST_MEMORY_CAPS` reply grants, 2^18 (1 GiB)
/// (services/memmgr/docs/ipc-interface.md § Label 1): a best-effort request
/// for more gets a partial grant of this many, which the caller completes with
/// more requests, and a contiguous one fails. It bounds a grant's zero, which
/// runs with neither G nor a stripe held, so no other memmgr thread waits on
/// it (a teardown of its requester waits in procmgr, [`handle_process_died`]),
/// but counts toward the zeroing thread's run limit ([`RUN_LIMIT_TICKS`]): about a
/// second at the 1 GiB/s of a slow memory system, five times under the limit
/// (docs/limits.md § memmgr). The value is the IPC contract's
/// ([`memmgr_labels::GRANT_REPLY_PAGES`]), which a caller sizes its requests by.
const GRANT_REPLY_PAGES: u32 = memmgr_labels::GRANT_REPLY_PAGES;

/// Run `f` with neither G nor the turn's stripe held, then take the stripe of
/// `key` and G again, in that order (services/memmgr/docs/memory-pool.md
/// § Concurrency), for a stretch whose length a caller's request sets, which
/// no other thread then waits on: a grant's zero ([`zero_grant`]), or a
/// `PROCESS_DIED` call's revokes ([`revoke_owed`]). The stripe
/// taken is released once the reply is settled, as the turn's first would
/// have been.
fn release_turn_for<R>(held: &mut Held, answer: &mut Answer, key: u64, f: impl FnOnce() -> R) -> R
{
    release_for(held, || {
        drop(answer.stripe.take());
        let r = f();
        answer.stripe = Some(STRIPES.lock(key));
        r
    })
}

/// Zero every run of `grant` before it leaves memmgr
/// (services/memmgr/docs/memory-pool.md § Frame contents), with no lock held
/// ([`release_turn_for`], taking the stripe of `key` again after), its pages
/// charged to the budget node `node` while the zero runs, so no other
/// admission takes the room the grant was admitted to, and the grant counted on
/// the requester's record `rec`, so the record outlives the zero whatever
/// teardown runs meanwhile ([`free_pool::Ledger::charge_in_flight`]). The runs
/// are on no frame list and in no pool meanwhile, and memmgr's caps are the
/// only ones to them, so no other request, nor the requester's death, reaches
/// them. Returns whether every run is zero; the charge and the count are
/// released either way, under G, and the caller records the runs or returns
/// them to the pool before it releases G. `false`, with nothing zeroed, when
/// the record cannot count one more grant, which the thread count rules out
/// ([`THREAD_SLOTS`]).
fn zero_grant(
    held: &mut Held,
    answer: &mut Answer,
    key: u64,
    rec: NodeIdx,
    node: NodeIdx,
    grant: &Grant,
) -> bool
{
    let entries = grant.entries();
    let pages = entries
        .iter()
        .fold(0u64, |sum, &(_, p, _)| sum.saturating_add(u64::from(p)));
    if !held.charge_in_flight(rec, node, pages)
    {
        return false;
    }
    let zeroed = release_turn_for(held, answer, key, || {
        entries
            .iter()
            .all(|&(outer, p, _)| zero_run(outer, u64::from(p)).is_ok())
    });
    held.uncharge_in_flight(rec, node, pages);
    zeroed
}

/// Roll back a grant: return its runs to the pool and delete the inner
/// derivations already minted, `inner`.
fn rollback_grant(l: &mut MemLedger, grant: &Grant, inner: &[u64])
{
    // The copies go first: a run joins the pool merging with its neighbours,
    // which the kernel refuses while another slot names the run's object.
    for &slot in inner
    {
        let _ = syscall::cap_delete(slot);
    }
    for &(o, p, phys) in grant.entries()
    {
        insert_run(
            l,
            FreeRun {
                cap_slot: o,
                page_count: u64::from(p),
                phys_base: phys,
            },
        );
    }
}

/// Undo the frame descriptors of `n` grant entries pushed onto `rec`.
fn pop_frames(l: &mut MemLedger, rec: NodeIdx, n: usize)
{
    for _ in 0..n
    {
        let _ = l.pop_frame(rec);
    }
}

/// Admit a grant of `want_pages` to the budget node `charge` of a node
/// handle ([`admit_node`]), or to that of `rec` for [`NODE_NULL`]
/// ([`admit`]), then select its runs, as one run when `flags` carries
/// `REQUIRE_CONTIGUOUS`, else best-effort. The whole request is admitted
/// before any run leaves the pool: a charge over a max fails `LIMIT`,
/// whatever part of it the pool could serve; one that would take the growth
/// floor fails as exhaustion, with the out-of-memory code of the fit, as a
/// failed selection does. A contiguous grant of one demand chunk takes the
/// first run of the receiving thread's cache `cache` when that run starts
/// at a 64 KiB-aligned address, as a demand fault takes it, with no
/// selection or split, so its cost follows no layout the pool's history left
/// and it is carved as aligned as a selection would carve it
/// (services/memmgr/docs/memory-pool.md § Per-CPU caches).
fn select_admitted(
    l: &mut MemLedger,
    rec: NodeIdx,
    charge: NodeIdx,
    want_pages: u32,
    flags: u32,
    cache: NodeIdx,
) -> Result<Grant, u64>
{
    let fit = if flags & memmgr_labels::REQUIRE_CONTIGUOUS == 0
    {
        Fit::BestEffort
    }
    else
    {
        Fit::Contiguous
    };
    let admitted = if charge == NODE_NULL
    {
        admit(l, rec, u64::from(want_pages), 0)
    }
    else
    {
        admit_node(l, charge, u64::from(want_pages))
    };
    match admitted
    {
        Ok(()) =>
        {
            if fit == Fit::Contiguous
                && want_pages == DEMAND_CHUNK_PAGES
                && l.pool
                    .cache_first(&l.arena, cache)
                    .is_some_and(|(run, _)| run.phys_base.is_multiple_of(CHUNK_BYTES))
                && let Some(run) = l.pool.cache_pop(&mut l.arena, cache)
            {
                let mut grant = Grant {
                    entries: [(0, 0, 0); MAX_GRANT_RUNS],
                    count: 1,
                };
                grant.entries[0] = (run.cap_slot, want_pages, run.phys_base);
                return Ok(grant);
            }
            select(l, want_pages, fit)
        }
        Err(ChargeError::Limit) => Err(memmgr_errors::LIMIT),
        Err(ChargeError::Reserve) => Err(match fit
        {
            Fit::Contiguous => memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS,
            Fit::BestEffort | Fit::UpTo => memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT,
        }),
    }
}

/// The budget node a grant with `REQUEST_CHARGE_NODE` is charged to: the
/// node of the live handle state the node handle badge `badge`, full or
/// charge-only, names. `None` for a badge that is no node handle's or whose
/// state is gone.
fn charge_node_of(l: &MemLedger, badge: u64) -> Option<NodeIdx>
{
    if Badge::from_raw(badge).kind() != memmgr_labels::NODE_HANDLE
    {
        return None;
    }
    charge_handle_of(l, badge).map(|(_, s)| s.node)
}

/// The record of the requester `badge` and the budget node its grant is
/// charged to: [`NODE_NULL`] (the record's own node) without
/// `REQUEST_CHARGE_NODE` in `flags`, else the node of the node handle whose
/// badge `charge_badge` is ([`charge_node_of`]). `None` for an unknown
/// requester, or a charge node that is missing or gone.
fn request_target(
    l: &mut MemLedger,
    badge: u64,
    flags: u32,
    charge_badge: Option<u64>,
) -> Option<(NodeIdx, NodeIdx)>
{
    let rec = l.find_front(badge)?;
    if flags & memmgr_labels::REQUEST_CHARGE_NODE == 0
    {
        return Some((rec, NODE_NULL));
    }
    charge_badge
        .and_then(|b| charge_node_of(l, b))
        .map(|charge| (rec, charge))
}

/// `REQUEST_MEMORY_CAPS`: grant `want_pages` pages to the caller, charged to
/// its own budget node, or with `REQUEST_CHARGE_NODE` to the node of the node
/// handle in `caps[0]` (services/memmgr/docs/ipc-interface.md § Label 1). A
/// cap in `caps[0]` is deleted on every path.
///
/// The grant's runs are selected and charged under G, zeroed with neither G
/// nor the caller's stripe held, on no record meanwhile ([`zero_grant`]), and
/// recorded on the caller's record, with the caller's copies derived, once G
/// and the stripe are taken again (services/memmgr/docs/memory-pool.md
/// § Concurrency, A grant's zero). A reply grants at most
/// [`GRANT_REPLY_PAGES`].
fn handle_request_memory_caps(
    held: &mut Held,
    req: &IpcMessage,
    caps: &[u64],
    answer: &mut Answer,
    service_ep: u64,
)
{
    let arg = req.word(0);
    // `data[0]` packs `want_pages` in its low half and the flags in its high
    // half, so one request asks for at most `u32::MAX` pages; a larger need
    // takes more requests.
    let want_pages = (arg & 0xFFFF_FFFF) as u32;
    let flags = (arg >> 32) as u32;
    let l: &mut MemLedger = held;
    // The charge node's handle is read and deleted first, so no path keeps it.
    let charge_badge = caps.first().and_then(|&cap| cap_badge(service_ep, cap));

    let known = memmgr_labels::REQUIRE_CONTIGUOUS | memmgr_labels::REQUEST_CHARGE_NODE;
    if want_pages == 0 || flags & !known != 0
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    // One reply grants at most [`GRANT_REPLY_PAGES`]: a best-effort request
    // over it gets a partial grant, which the caller completes; a contiguous
    // one cannot be split, and fails.
    if flags & memmgr_labels::REQUIRE_CONTIGUOUS != 0 && want_pages > GRANT_REPLY_PAGES
    {
        answer.set_status(memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS);
        return;
    }
    let want_pages = want_pages.min(GRANT_REPLY_PAGES);

    let Some((rec, charge)) = request_target(l, req.badge, flags, charge_badge)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let account = grant_charge(charge, charge_badge);
    // Every slot the grant's frame descriptors and their grant links take,
    // and a charged grant's holder link, before any run leaves the pool, so a
    // full arena fails the request whole.
    let link = u64::from(charge != NODE_NULL);
    if !ensure_slots(l, GRANT_RUN_SLOTS.saturating_add(link))
    {
        answer.set_status(memmgr_errors::QUOTA);
        return;
    }

    let grant = match select_admitted(l, rec, charge, want_pages, flags, answer.cache)
    {
        Ok(g) => g,
        Err(memmgr_errors::LIMIT) =>
        {
            answer.set_status(memmgr_errors::LIMIT);
            return;
        }
        Err(code) =>
        {
            let reply = IpcMessage::builder(code)
                .word(0, l.pool.free_pages())
                .word(1, l.pool.run_count())
                .word(2, l.pool.largest_pages(&l.arena))
                .build();
            answer.set(reply);
            return;
        }
    };

    // The grant is zeroed before anything records it, charged meanwhile to the
    // node it was admitted to. The caller's stripe is its own (the label names
    // no child, `stripe_key`).
    let node = if charge == NODE_NULL
    {
        l.record(rec).map(|r| r.budget)
    }
    else
    {
        Some(charge)
    };
    let Some(node) = node
    else
    {
        rollback_grant(l, &grant, &[]);
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if !zero_grant(held, answer, req.badge, rec, node, &grant)
    {
        // A run that cannot be cleared stays with memmgr: the grant goes back
        // to the pool whole, and every hand-out zeroes what it takes.
        rollback_grant(held, &grant, &[]);
        answer.set_status(memmgr_errors::QUOTA);
        return;
    }
    let l: &mut MemLedger = held;
    // The caller, or the node handle it charges, may have gone while the zero
    // ran, and other requests may have taken the slots ensured above: the runs
    // then go back to the pool, zero.
    let Some((rec, _)) =
        request_target(l, req.badge, flags, charge_badge).filter(|&(_, c)| c == charge)
    else
    {
        rollback_grant(l, &grant, &[]);
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if !ensure_slots(l, GRANT_RUN_SLOTS.saturating_add(link))
    {
        rollback_grant(l, &grant, &[]);
        answer.set_status(memmgr_errors::QUOTA);
        return;
    }

    record_grant(l, req, rec, account, grant, answer);
}

/// The account of a grant charged to `charge` ([`NODE_NULL`] for the
/// requester's own node) through the node handle whose badge is
/// `charge_badge` ([`free_pool::GrantCharge`]). A handle with less than a full
/// node handle's rights is a charge-only one, through which its holder takes a
/// page on the node owner's behalf, so the grant owes a revoke at its holder's
/// death; a full handle names a node its holder made or was given whole
/// (services/memmgr/docs/memory-pool.md § Reclamation).
fn grant_charge(charge: NodeIdx, charge_badge: Option<u64>) -> free_pool::GrantCharge
{
    let full = charge_badge
        .is_some_and(|b| Badge::from_raw(b).rights() == memmgr_labels::NODE_HANDLE_RIGHTS);
    if charge == NODE_NULL
    {
        free_pool::GrantCharge::Own
    }
    else if full
    {
        free_pool::GrantCharge::Full(charge)
    }
    else
    {
        free_pool::GrantCharge::ChargeOnly(charge)
    }
}

/// Record the zeroed `grant` on the caller's record `rec`, charged to
/// `charge` ([`grant_charge`]), each run under a fresh region id, derive the caller's copies, and set the reply with its
/// undo ([`handle_request_memory_caps`]). On any failure the whole grant
/// goes back to the pool.
fn record_grant(
    l: &mut MemLedger,
    req: &IpcMessage,
    rec: NodeIdx,
    charge: free_pool::GrantCharge,
    grant: Grant,
    answer: &mut Answer,
)
{
    // Account each peeled outer to the caller's record under a fresh region
    // id, then derive the inner copy that ships in the reply. On any failure,
    // roll the entire grant back to the pool.
    let mut inner = [0u64; MAX_GRANT_RUNS];
    let mut region_ids = [0u64; MAX_GRANT_RUNS];
    for (i, &(outer, pages, phys)) in grant.entries().iter().enumerate()
    {
        let Some(region_id) = l.push_grant(rec, outer, pages, phys, FRAME_VA_UNMAPPED, charge)
        else
        {
            // Entries before `i` already have frame descriptors on the record;
            // their outers go back to the pool below, so the descriptors must
            // come off too or process-death reclaim would double-pool the caps.
            pop_frames(l, rec, i);
            rollback_grant(l, &grant, inner.get(..i).unwrap_or_default());
            answer.set_status(memmgr_errors::QUOTA);
            return;
        };
        // `i` indexes a grant entry, so it is below `MAX_GRANT_RUNS`.
        if let Some(slot) = region_ids.get_mut(i)
        {
            *slot = region_id;
        }
        let Some(d) = derive_for_caller(outer, req.badge)
        else
        {
            pop_frames(l, rec, i.saturating_add(1));
            rollback_grant(l, &grant, inner.get(..i).unwrap_or_default());
            answer.set_status(memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT);
            return;
        };
        if let Some(slot) = inner.get_mut(i)
        {
            *slot = d;
        }
    }

    // Build the reply:
    //   data[0]                  = cap_count
    //   data[1..1+count]         = page_count_for_cap_i (u32 in low half)
    //   data[1+count..1+2*count] = region_id_for_cap_i (u64, opaque)
    //   caps[0..count]           = Memory caps (`grant_rights` derivations)
    // A best-effort grant MAY cover fewer pages than asked (a partial grant);
    // the caller requests the rest.
    let count = grant.count;
    let mut builder = IpcMessage::builder(memmgr_errors::SUCCESS).word(0, count as u64);
    for (i, (&(_, pages, _), &region_id)) in grant.entries().iter().zip(&region_ids).enumerate()
    {
        // `i < count <= MAX_GRANT_RUNS`, so the word indices are small.
        builder = builder.word(i.saturating_add(1), u64::from(pages));
        builder = builder.word(count.saturating_add(1).saturating_add(i), region_id);
    }
    for &slot in inner.get(..count).unwrap_or_default()
    {
        builder = builder.cap(slot);
    }
    // A reply that does not reach the caller (caller gone, or its CSpace
    // could not accept the cap transfer: the kernel woke it with a synthetic
    // failure instead) moved no inner derivation, and the grant never landed:
    // its undo takes it back entirely, or the inners stay stranded in
    // memmgr's CSpace and the frames stay accounted to a caller that never
    // received them.
    answer.set_undoable(builder.build(), Undo::Grant { rec, grant, inner });
}

fn handle_release_memory_caps(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    // Any inner caps the caller handed back were deleted by `dispatch`: a
    // release names regions by the region id of their grant, never by cap.
    let Some(rec) = l.find(req.badge)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };

    // Each word names a previously-granted region by the region id memmgr
    // reported in the grant reply. Take every match back, into the pool or
    // onto the deferred list as `quiescent` decides; unmatched ids are
    // ignored, so release is idempotent and a racing double-release (a
    // joined thread plus the detached-thread reaper) is harmless, and a
    // record never reissues an id, so a late duplicate cannot take a later
    // grant. Clamp to the words actually present to stay in bounds.
    let count = (req.word(0) as usize).min(req.word_count().saturating_sub(1));
    recheck_deferred(l);
    for i in 0..count
    {
        let _ = l.release_frame_by_region(rec, req.word(i.saturating_add(1)), quiescent);
    }
    answer.set_status(memmgr_errors::SUCCESS);
}

/// The budget node a `REGISTER_PROCESS` names as the new node's parent by
/// the memmgr badge of its process: [`NODE_NULL`] for 0, a top-level node.
/// `None` for a badge no record carries, or a reserved boot record's
/// (`MEMMGR_SELF_BADGE`, `INIT_SELF_BADGE`), which no process is created
/// under.
fn budget_parent(l: &MemLedger, badge: u64) -> Option<NodeIdx>
{
    if badge == 0
    {
        return Some(NODE_NULL);
    }
    if badge == MEMMGR_SELF_BADGE || badge == INIT_SELF_BADGE
    {
        return None;
    }
    l.find(badge)
        .and_then(|rec| l.record(rec))
        .map(|r| r.budget)
}

fn handle_register_process(
    l: &mut MemLedger,
    req: &IpcMessage,
    caps: &[u64],
    answer: &mut Answer,
    service_ep: u64,
    procmgr_badge: u64,
)
{
    // The charge node's handle, read and deleted before any refusal, so no
    // path leaves it in memmgr's CSpace.
    let charge_key = caps.first().and_then(|&cap| cap_badge(service_ep, cap));
    if req.badge != procmgr_badge
    {
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }

    if req.word(0) != u64::from(ipc::MEMMGR_LABELS_VERSION)
    {
        answer.set_status(memmgr_errors::LABEL_VERSION_MISMATCH);
        return;
    }
    let flags = req.word(1);
    // The badge's rights, PHYS_CLASS and POOL_STATUS by their flags; a flag
    // memmgr does not know is refused.
    let Some(rights) = memmgr_labels::register_rights(flags)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };

    // The new process's budget node: under the node of the process whose
    // memmgr badge `data[2]` names, or top-level for 0, or with
    // `REGISTER_CHARGE_NODE` under the node the handle in `caps[0]` names,
    // with the max in `data[3]` when `REGISTER_MAX` is set
    // (services/memmgr/docs/ipc-interface.md § Label 3). The reserved boot
    // records are no parent.
    let parent = if flags & memmgr_labels::REGISTER_CHARGE_NODE == 0
    {
        budget_parent(l, req.word(2))
    }
    else
    {
        charge_key
            .filter(|&k| {
                Badge::from_raw(k).grants(memmgr_labels::NODE_HANDLE, memmgr_labels::NODE_REGISTER)
            })
            .and_then(|k| handle_of(l, k))
            .map(|(_, s)| s.node)
    };
    let Some(parent) = parent
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let spec = NodeSpec {
        parent,
        max: if flags & memmgr_labels::REGISTER_MAX == 0
        {
            NO_MAX
        }
        else
        {
            req.word(3)
        },
        reserve: flags & memmgr_labels::REGISTER_RESERVE != 0,
    };
    let Some(new_badge) = mint_process_badge(l, rights)
    else
    {
        // Unreachable: the entropy pool is seeded before any userspace runs.
        // Surface it as a registration failure (procmgr fails the spawn).
        answer.set_status(memmgr_errors::TOO_MANY_PROCESSES);
        return;
    };

    // The record, its caps, its budget node, the node's reclaim state and
    // counters and, with `REGISTER_NODE_HANDLE`, the node's handle state and
    // its owned link are arena nodes and
    // the index grows with them, so the table refuses for want of room only
    // when the arena cannot grow: system RAM is exhausted.
    let want_handle = flags & memmgr_labels::REGISTER_NODE_HANDLE != 0;
    ensure_index(l);
    let handle_slots = if want_handle { HANDLE_SLOTS } else { 0 };
    if !ensure_slots(l, PROCESS_SLOTS.saturating_add(handle_slots))
    {
        answer.set_status(memmgr_errors::TOO_MANY_PROCESSES);
        return;
    }
    let rec = match l.insert_process(new_badge, spec)
    {
        Ok(rec) => rec,
        Err(NodeError::Parent) =>
        {
            answer.set_status(memmgr_errors::INVALID_ARGUMENT);
            return;
        }
        Err(NodeError::Depth) =>
        {
            answer.set_status(memmgr_errors::LIMIT);
            return;
        }
        Err(NodeError::NoSlot) =>
        {
            answer.set_status(memmgr_errors::TOO_MANY_PROCESSES);
            return;
        }
    };
    // The max the node took, after the clamp to its parent chain's headroom.
    let max = l.budget(rec).map_or(NO_MAX, |b| b.max);

    reply_registration(l, rec, new_badge, max, flags, service_ep, answer);
}

/// Reply a registration of the record `rec`: its badge, its node's `max`,
/// the SEND badged with it and, with `REGISTER_NODE_HANDLE` in `flags`, a
/// node handle to its node (services/memmgr/docs/ipc-interface.md § Label 3). A cap that cannot
/// be derived, or a reply that does not reach procmgr, removes the record.
fn reply_registration(
    l: &mut MemLedger,
    rec: NodeIdx,
    new_badge: u64,
    max: u64,
    flags: u64,
    service_ep: u64,
    answer: &mut Answer,
)
{
    let Ok(send_cap) =
        syscall::cap_derive_badge(service_ep, syscall::RIGHTS_EP_SEND_GRANT, new_badge)
    else
    {
        drop_new_record(l, new_badge);
        answer.set_status(memmgr_errors::TOO_MANY_PROCESSES);
        return;
    };
    // The node's handle, owned by the new record, so it goes with it.
    let handle_cap = if flags & memmgr_labels::REGISTER_NODE_HANDLE != 0
    {
        let Some(cap) = record_handle(l, rec, service_ep)
        else
        {
            let _ = syscall::cap_delete(send_cap);
            drop_new_record(l, new_badge);
            answer.set_status(memmgr_errors::TOO_MANY_PROCESSES);
            return;
        };
        Some(cap)
    }
    else
    {
        None
    };

    let mut reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, new_badge)
        .word(1, max)
        .cap(send_cap);
    if let Some(cap) = handle_cap
    {
        reply = reply.cap(cap);
    }
    // A reply that does not reach procmgr (it is gone, or its CSpace could not
    // take the caps) moved no cap, and no process will ever carry this badge:
    // its undo drops them all, or a cap stays in memmgr's CSpace and the
    // record holds a node no `PROCESS_DIED` will free.
    answer.set_undoable(
        reply.build(),
        Undo::Registration {
            badge: new_badge,
            send_cap,
            handle_cap,
        },
    );
}

/// Delete one cap memmgr holds, ignoring a stale handle: the release callback
/// of [`free_pool::Ledger::teardown`], which hands it each limit and
/// donation-end Notification of the handle states and registrations it drops.
fn delete_cap(cap: u64)
{
    let _ = syscall::cap_delete(cap);
}

/// Remove the record of `badge`, just made, whose registration failed: its
/// teardown ([`free_pool::Ledger::teardown`]), whole, which is one batch, since
/// a record whose badge procmgr never received holds nothing but, at most,
/// its own node's handle state, which has no holder.
fn drop_new_record(l: &mut MemLedger, badge: u64)
{
    if let Some(rec) = l.find(badge)
    {
        let _ = l.begin_teardown(rec);
    }
    while l.teardown(badge, TEARDOWN_BATCH, run_windows, quiescent, delete_cap) == Teardown::More
    {}
}

/// Give the budget node of the record `rec` handle state and derive a node
/// handle to it on `service_ep` (services/memmgr/docs/ipc-interface.md § Node
/// Handles). `None`, with nothing left behind but the state, which goes with
/// the record, when the key draw, the arena or the derivation fails.
fn record_handle(l: &mut MemLedger, rec: NodeIdx, service_ep: u64) -> Option<u64>
{
    let key = mint_node_key(l)?;
    let h = l.attach_record_handle(rec, key).ok()?;
    let key = l.handle(h)?.key;
    syscall::cap_derive_badge(service_ep, syscall::RIGHTS_EP_SEND_GRANT, key).ok()
}

fn handle_process_died(held: &mut Held, req: &IpcMessage, answer: &mut Answer, procmgr_badge: u64)
{
    if req.badge != procmgr_badge
    {
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }
    // The dead process is named by its memmgr badge in `data[0]`, which
    // procmgr recorded from the `REGISTER_PROCESS` reply, not by a
    // transferred cap. Any cap the caller attached was deleted by `dispatch`.
    let dead_badge = req.word(0);

    // By the time PROCESS_DIED reaches memmgr, procmgr has revoked and
    // deleted the child's CSpace and AddressSpace, so every kernel object the
    // child alone referenced has been freed (auto-reclaim credits its bytes
    // back to the `MemoryObject` memmgr's outer cap shares) and the child's
    // mappings are gone. An object another process still references, a
    // capability to the frame another process holds, or a mapping another
    // address space holds, outlives the child: `quiescent` checks each
    // frame, and the teardown pools the frames it accepts and parks the rest
    // on the deferred list (services/memmgr/docs/memory-pool.md
    // § Reclamation). Each descriptor slot becomes the run's slot, so neither
    // move can fail. Reachability-only for the identity: these pages were
    // already counted in pool_total at acquisition. No unmap is performed.
    //
    // The first call begins the teardown: the record turns dying, found by
    // no lookup but the teardown's, so a late request naming the badge finds
    // no record, as once the record is gone. Each call then runs one batch
    // (`TEARDOWN_BATCH`) and replies `TEARDOWN_MORE` while the record is
    // left with more to take, and `TEARDOWN_WAIT` while it is left holding
    // nothing but grants whose zero runs (`zero_grant`), each of which
    // returns its runs to the pool when it ends, finding its requester dying;
    // procmgr calls again until the record is gone (services/memmgr/docs/
    // ipc-interface.md § Label 4), so the reply that ends it means every
    // page of the process is back.
    //
    // memmgr's delegated address-space cap is NOT deleted. It is a
    // `cap_derive` child of the child's AddressSpace cap (procmgr's
    // `DELEGATE_ASPACE` derivation), so procmgr's `cap_revoke` of that
    // AddressSpace during child teardown — which runs before this
    // `PROCESS_DIED` — has already revoked memmgr's copy and freed its CSpace
    // slot. The record's `aspace_cap` is by then a stale slot index that
    // memmgr's allocator may have reused for an unrelated cap (e.g. a pool-run
    // tail); deleting it would free that cap and corrupt the free pool. The
    // teardown's start clears it, so nothing reads it after.
    //
    // The pressure Notification cap, by contrast, is memmgr's own derivation
    // that no teardown revokes, and it keeps the Notification alive: it is
    // deleted at the start, before any frame is taken back, so the frame the
    // Notification was retyped from passes the quiescence check instead of
    // waiting on the deferred list. Its handle carries the slot's generation,
    // so a cap the client revoked meanwhile is refused rather than freeing a
    // reused slot. The limit Notification of each node handle state the
    // process owns goes the same way: the teardown drops those states, and
    // hands `delete_cap` each limit cap, before it takes a frame back.
    //
    // Each process holding grants charged to a node whose handle state the
    // dead process owns is sent its donation-end Notification by the retire
    // step that frees the state's holder links ([`retire_step`]): their
    // charge stays on the nodes until each holder releases its grants.
    //
    // A grant the process took through a charge-only node handle, on the
    // node owner's behalf, has the derivations of its cap revoked before the
    // batch takes it back ([`revoke_owed`]), with no lock held.
    let l: &mut MemLedger = held;
    if let Some(rec) = l.find(dead_badge)
    {
        let pressure = l.begin_teardown(rec);
        if pressure != 0
        {
            let _ = syscall::cap_delete(pressure);
        }
    }
    revoke_owed(held, answer, stripe_key(req, procmgr_badge), dead_badge);
    let l: &mut MemLedger = held;
    recheck_deferred(l);
    // Idempotent: a badge that names no record, live or dying, is done.
    let left = match l.teardown(
        dead_badge,
        TEARDOWN_BATCH,
        run_windows,
        quiescent,
        delete_cap,
    )
    {
        Teardown::More => memmgr_labels::TEARDOWN_MORE,
        Teardown::Zeroing | Teardown::Revoking => memmgr_labels::TEARDOWN_WAIT,
        Teardown::Gone => 0,
    };
    answer.set(
        IpcMessage::builder(memmgr_errors::SUCCESS)
            .word(0, left)
            .build(),
    );
}

/// Revoke the derivations of each grant of the dying record of `badge` that
/// owes a revoke ([`free_pool::Revoke::Owed`]) among the frames the turn's
/// teardown batch can reach, at most [`TEARDOWN_STEPS`], then mark them
/// revoked, so the batch takes them back (services/memmgr/docs/memory-pool.md
/// § Reclamation). Each grant is marked as being revoked first
/// ([`free_pool::Revoke::Revoking`]), so no other call revokes it again or
/// takes it back meanwhile, a call that reaches it answering `TEARDOWN_WAIT`.
/// The revokes then run with neither G nor the turn's stripe held
/// ([`release_turn_for`], the stripe of `key` taken again after): each is
/// linear in the derivations the grant's lendees made under its cap, which
/// they, not memmgr, bound (docs/limits.md § memmgr), so no other turn waits
/// on them, and the thread yields within a long one and after each, so none
/// counts towards the run limit past one kernel call
/// ([`RUN_LIMIT_TICKS`]).
fn revoke_owed(held: &mut Held, answer: &mut Answer, key: u64, badge: u64)
{
    let mut caps = [0u64; TEARDOWN_STEPS as usize];
    let n = held.begin_revokes(badge, &mut caps);
    let owed = caps.get(..n).unwrap_or_default();
    if owed.is_empty()
    {
        return;
    }
    release_turn_for(held, answer, key, || {
        for &cap in owed
        {
            // A refused revoke leaves a derivation that keeps the run off
            // the free pool, as the batch's quiescence check finds.
            let _ = syscall::cap_revoke_all(cap);
            // Resets this thread's run count, as `cap_revoke_all` does
            // within a revoke longer than one call: the lendees choose how
            // long the revokes last, and must not reach the run limit.
            let _ = syscall::thread_yield();
        }
    });
    held.revoked(badge, caps.len(), owed);
}

/// Procmgr-only: take permanent ownership of the Memory caps in `caps` (every
/// cap the message carried) and add them to the free pool.
fn handle_donate_memory_caps(
    l: &mut MemLedger,
    badge: u64,
    caps: &[u64],
    answer: &mut Answer,
    procmgr_badge: u64,
)
{
    // Caller (procmgr's init reap) is permanently transferring init's
    // reclaimed Memory caps into memmgr's pool (the donated set is specified
    // in `docs/process-lifecycle.md` § Init reap and
    // `services/memmgr/docs/ipc-interface.md` § Label 5:
    // `DONATE_MEMORY_CAPS`). Each donated cap must carry the full pool-frame
    // rights ([`POOL_FRAME_RIGHTS`]) so memmgr can derive the R / RW / RX
    // inner a demand fault or REQUEST_MEMORY_CAPS consumer needs and retype
    // on their behalf.
    //
    // memmgr does not check a donated cap's provenance, so donation is
    // procmgr-only: any other client holds caps derived from memmgr's own
    // grants, and accepting one would put frames memmgr has already lent out
    // into the free pool a second time. memmgr validates only the cap shape
    // via `cap_info` — a malformed or under-rights cap from a buggy loader
    // rejects rather than poisoning the pool.
    if badge != procmgr_badge
    {
        delete_caps(caps);
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }
    let mut accepted_caps: u32 = 0;
    let mut accepted_pages: u64 = 0;
    for &slot in caps
    {
        let Some(run) = pool_run_of(slot)
        else
        {
            let _ = syscall::cap_delete(slot);
            continue;
        };
        // The cap is valid and now permanently owned by memmgr (it is never
        // deleted past this point). Count it on ownership, not on pool
        // residency: pool_total must equal the live owned set whether the run
        // reaches the pool or stays out of circulation.
        accepted_caps = accepted_caps.saturating_add(1);
        accepted_pages = accepted_pages.saturating_add(run.page_count);
        pool_total_add(run.page_count);
        take_donated(l, run);
    }
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, u64::from(accepted_caps))
        .word(1, accepted_pages)
        .word(2, pool_total_pages())
        .build();
    answer.set(reply);
}

/// Place a donated run: in the free pool when memmgr's cap is the only
/// reference to its Memory object and none of its bytes is retyped
/// ([`held_alone`]), else on the deferred list, charged to no budget node,
/// until a recheck finds it quiescent. A donated run can still be reached
/// (devmgr's derivation of a boot module's source, or a kernel object init
/// retyped that outlives it), and the kernel refuses its merges until then,
/// so it waits where a recheck pools it, merging it as it joins. With no slot
/// for the deferred run, even the reserve, it stays owned and counted in
/// `pool_total` but out of circulation.
fn take_donated(l: &mut MemLedger, run: FreeRun)
{
    if held_alone(&run)
    {
        insert_run(l, run);
        return;
    }
    let node = Node::Deferred(DeferredRun {
        run,
        budget: NODE_NULL,
    });
    let idx = if ensure_slots(l, 1)
    {
        l.arena.alloc(node, NODE_NULL)
    }
    else
    {
        l.arena.alloc_reserved(node, NODE_NULL)
    };
    if let Some(idx) = idx
    {
        l.deferred.park(&mut l.arena, idx);
    }
}

/// The free run a RAM Memory cap in `slot` describes, read from the kernel:
/// its whole size (any size, as a `u64` page count) and physical base.
/// `None` when the slot is not a Memory cap, lacks the full pool-frame
/// rights ([`POOL_FRAME_RIGHTS`]), or covers no whole page.
fn pool_run_of(slot: u64) -> Option<FreeRun>
{
    // Required: Memory tag implied by MEMORY_SIZE selector returning Ok.
    // Required: full pool-frame rights (WRITE|EXECUTE|RETYPE|PHYS). An
    // under-rights frame cannot yield the R/RW/RX inner a demand fault or
    // REQUEST_MEMORY_CAPS consumer needs (cap_derive only narrows); it is
    // rejected rather than poisoning the pool, where it would surface later as
    // an intermittent consumer fault. The kernel mints every RAM cap
    // full-rights (`core/kernel/src/main.rs`, `core/kernel/src/cap/mod.rs`),
    // so this only fires on a mint-rights regression.
    let packed = syscall::cap_info(slot, syscall::CAP_INFO_TAG_RIGHTS).ok()?;
    if packed & POOL_FRAME_RIGHTS != POOL_FRAME_RIGHTS
    {
        return None;
    }
    let size_bytes = syscall::cap_info(slot, syscall::CAP_INFO_MEMORY_SIZE).ok()?;
    let phys_base = syscall::cap_info(slot, syscall::CAP_INFO_MEMORY_PHYS_BASE).ok()?;
    let page_count = size_bytes / PAGE_SIZE;
    (page_count > 0).then_some(FreeRun {
        cap_slot: slot,
        page_count,
        phys_base,
    })
}

/// Reply with the all-RAM-accounted identity terms plus the current free and
/// deferred totals and the largest free run (all in bytes): `system_ram`,
/// `kernel_reserved`, `pool_total`, `free`, `deferred`, `largest_free`,
/// then the reserve, the pressure level, `promised`, the store, the swapped
/// pages, the growth floor, the pages on disk, the free swap slots, the
/// evictions begun, the overcommit allowance, the draw room, the free pages
/// outside `promised`, the part of `promised` the evicted chunks of
/// committed regions hold, the used slots of memmgr's own `CSpace`, a
/// count, which a cap memmgr kept by mistake raises for good, memmgr's
/// metadata pages and the pages the frame records and the grants being
/// zeroed hold, and whether a
/// committed draw found too few free pages since the draw room last opened,
/// so memmgr evicts for frames until it opens, then the receive threads'
/// cached pages, the lock and restore counts, and the swapped pages of the
/// chunks lent to the committed draws, the exclusive holds of G by kind, and
/// its shared holds by kind and the shared takes that waited, the pages
/// reserved for superpage windows and the windows reserved and filled, and
/// the pages of the runs memmgr could not file, one snapshot so the pool's
/// accounts sum (services/memmgr/docs/ipc-interface.md § Label 6).
/// Read-only; the caller asserts `system_ram == kernel_reserved + pool_total`.
/// `pool_total` is the monotonic owned-RAM counter scaled to bytes; `free` is
/// the subset currently in free runs (lent to no process), which falls on
/// allocation and rises on reclamation; `deferred` is the subset reclaimed but
/// held on the deferred list while another process can still reach it;
/// `largest_free` is the largest single free run, the most one contiguous
/// grant can take. The identity facts arrive verbatim from the kernel.
fn handle_query_pool_status(l: &mut MemLedger, answer: &mut Answer, boot: &InitBootstrap)
{
    let pool_total_bytes = pool_total_pages().saturating_mul(PAGE_SIZE);
    let free_bytes = l.pool.free_pages().saturating_mul(PAGE_SIZE);
    let deferred_bytes = l.deferred.pages().saturating_mul(PAGE_SIZE);
    let largest_bytes = l.pool.largest_pages(&l.arena).saturating_mul(PAGE_SIZE);
    let reserve_bytes = reserve_pages(pool_total_pages()).saturating_mul(PAGE_SIZE);
    let [take, end, refill, other] = [
        HoldKind::FaultTake,
        HoldKind::FaultEnd,
        HoldKind::Refill,
        HoldKind::Other,
    ]
    .map(|kind| HOLDS.read(kind as usize));
    let [shared_take, shared_end] =
        [HoldKind::FaultTake, HoldKind::FaultEnd].map(|kind| shared_holds(kind as usize));
    let shared_waits = LEDGER.shared_waits();
    // One `words` call: a chain of `word` calls copies the builder once per
    // word, past the stack-frame bound.
    let words = [
        boot.system_ram_bytes,
        boot.kernel_reserved_bytes,
        pool_total_bytes,
        free_bytes,
        deferred_bytes,
        largest_bytes,
        reserve_bytes,
        pressure_wire(current_pressure()),
        l.promised().saturating_mul(PAGE_SIZE),
        l.store_pages().saturating_mul(PAGE_SIZE),
        l.swapped_pages().saturating_mul(PAGE_SIZE),
        l.growth_floor(pool_total_pages()).saturating_mul(PAGE_SIZE),
        l.disk_pages().saturating_mul(PAGE_SIZE),
        disk::free_slots(l),
        l.evictions(),
        l.allowance().saturating_mul(PAGE_SIZE),
        draw_room_pages(l).saturating_mul(PAGE_SIZE),
        l.uncommitted_free().saturating_mul(PAGE_SIZE),
        l.committed_swapped().saturating_mul(PAGE_SIZE),
        syscall::cap_info(boot.self_cspace, syscall_abi::CAP_INFO_CSPACE_USED).unwrap_or(0),
        l.metadata_pages().saturating_mul(PAGE_SIZE),
        l.held_pages().saturating_mul(PAGE_SIZE),
        u64::from(l.draw_short()),
        l.pool.cached_pages().saturating_mul(PAGE_SIZE),
        LEDGER.waits().0,
        LEDGER.waits().1,
        STRIPES.waits().0,
        STRIPES.waits().1,
        RESTORES.load(Ordering::Relaxed),
        RESTORE_HELD_US.load(Ordering::Relaxed),
        l.lent_pages().saturating_mul(PAGE_SIZE),
        take.0,
        take.1,
        end.0,
        end.1,
        refill.0,
        refill.1,
        other.0,
        other.1,
        shared_take.0,
        shared_take.1,
        shared_end.0,
        shared_end.1,
        shared_waits.0,
        shared_waits.1,
        l.pool.reserved_pages().saturating_mul(PAGE_SIZE),
        l.pool.window_counts().0,
        l.pool.window_counts().1,
        l.pool.stranded_pages().saturating_mul(PAGE_SIZE),
    ];
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .words(0, &words)
        .build();
    answer.set(reply);
}

/// Reply with the coarse pool status (services/memmgr/docs/ipc-interface.md
/// § Label 40): the level `QUERY_POOL_STATUS` `data[7]` reports, whether the
/// draw room is open (its `data[16]` at a demand chunk or more,
/// [`free_pool::Ledger::draw_open`]), and its `data[22]`, each a level or a
/// flag ([`memmgr_labels::pressure_reply`]). Read-only, on any client badge.
fn handle_query_pressure(l: &MemLedger, answer: &mut Answer)
{
    let words = memmgr_labels::pressure_reply(memmgr_labels::Pressure {
        level: pressure_wire(current_pressure()),
        draw_open: l.draw_open(pool_total_pages()),
        draw_short: l.draw_short(),
    });
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .words(0, &words)
        .build();
    answer.set(reply);
}

/// The shared holds of G of kind `kind` counted so far and the ticks they
/// lasted, summed over the reader slots ([`SHARED_HOLDS`]); each count
/// wraps, as its slot's does.
fn shared_holds(kind: usize) -> (u64, u64)
{
    SHARED_HOLDS.iter().fold((0, 0), |sum, holds| {
        let (count, ticks) = holds.0.read(kind);
        (sum.0.wrapping_add(count), sum.1.wrapping_add(ticks))
    })
}

/// Reply with the caller's own budget usage, in pages: `data[0]` the pages
/// charged to its node, `data[1]` the node's max (`u64::MAX` for none),
/// `data[2]` the pages charged to the node and every node below it, and
/// `data[3]` and `data[4]` the pages of `data[0]` resident and swapped, and
/// `data[5]` those charged for metadata (`free_pool::budget::meta_pages`):
/// a process's record and its budget node are one to one, so the record's
/// swapped pages are the node's own
/// (services/memmgr/docs/ipc-interface.md § Label 10). Attributed by
/// `req.badge`; an unknown badge is `INVALID_ARGUMENT`. Read-only.
fn handle_query_memory_usage(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let Some((rec, node)) = l
        .find(req.badge)
        .and_then(|rec| l.budget(rec).map(|node| (rec, node)))
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let swapped = l.swapped_of(rec);
    let counts = l.arena.counts(node.cells);
    let meta = free_pool::budget::meta_pages(counts.meta);
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, counts.own)
        .word(1, node.max)
        .word(2, counts.subtree)
        .word(3, counts.own.saturating_sub(swapped).saturating_sub(meta))
        .word(4, swapped)
        .word(5, meta)
        .build();
    answer.set(reply);
}

/// Register a demand-paged anonymous region for the calling process.
///
/// Attributed by `req.badge` (the caller's per-process badge). The region is
/// validated (page alignment, nonzero length, W^X, known prot and flag bits)
/// and stored against the caller's record; no mapping is installed here —
/// backing happens lazily in [`handle_fault`]. Its slots are charged to the
/// caller's budget node as metadata, and a region registered with
/// `REGION_COMMIT` is charged whole too, both admitted first
/// ([`admit_region`]; services/memmgr/docs/memory-pool.md § Distribution
/// policy, § Commit), and a reply that does not
/// reach the caller unregisters it again, as a grant whose reply fails is
/// rolled back, so a caller whose call was interrupted repeats it.
fn handle_register_region(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let va_base = req.word(0);
    let len = req.word(1);
    let prot = req.word(2);
    let flags = req.word(3);

    let known_prot = MAP_READ | MAP_WRITABLE | MAP_EXECUTABLE;
    let wx = MAP_WRITABLE | MAP_EXECUTABLE;
    if len == 0
        || !va_base.is_multiple_of(PAGE_SIZE)
        || !len.is_multiple_of(PAGE_SIZE)
        || va_base.checked_add(len).is_none()
        || prot & !known_prot != 0
        || prot & wx == wx
        || flags & !(memmgr_labels::REGION_COMMIT | memmgr_labels::REGION_NO_EVICT) != 0
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    let commit = if flags & memmgr_labels::REGION_COMMIT == 0
    {
        Commit::Uncommitted
    }
    else
    {
        Commit::Committed
    };

    let Some(rec) = l.find(req.badge)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if let Err(e) = admit_region(l, rec, len, commit)
    {
        answer.set_status(commit_refusal(e));
        return;
    }
    let region = DemandRegion {
        va_base,
        len,
        prot,
        evict: if flags & memmgr_labels::REGION_NO_EVICT == 0
        {
            Evict::Allowed
        }
        else
        {
            Evict::Never
        },
    };
    let mut result = l.add_region(rec, region, commit);
    // A committed region's commitment takes a slot beside the region's.
    let slots = if commit == Commit::Committed { 2 } else { 1 };
    if result == Err(RegionError::NoSlot) && ensure_slots(l, slots)
    {
        result = l.add_region(rec, region, commit);
    }
    let reg = match result
    {
        Ok(reg) => reg,
        // `rec` came from `find` above, so `NoRecord` cannot arise; it would
        // mean an unknown caller, which is an invalid argument too. A region of
        // the process's own memory names no object, so neither can the object
        // errors.
        Err(
            RegionError::Overlap
            | RegionError::NoRecord
            | RegionError::NoObject
            | RegionError::OutsideObject
            | RegionError::MapBound,
        ) =>
        {
            answer.set_status(memmgr_errors::INVALID_ARGUMENT);
            return;
        }
        Err(RegionError::NoSlot) =>
        {
            answer.set_status(memmgr_errors::QUOTA);
            return;
        }
    };
    let reply = IpcMessage::new(memmgr_errors::SUCCESS);
    if commit == Commit::Committed
    {
        // A caller the reply does not reach did not learn of the registration,
        // and repeats the call: the undo removes it, or the repeat finds an
        // overlap and the commitment stays charged. Nothing faulted in it yet,
        // since the undo runs before memmgr serves another message.
        answer.set_undoable(
            reply,
            Undo::Region {
                rec,
                reg,
                zero: None,
            },
        );
    }
    else
    {
        answer.set(reply);
    }
}

/// The reply code of a refused region or commitment: `LIMIT` at a max, else
/// `OUT_OF_MEMORY_BEST_EFFORT`, the RAM outside `promised` and the growth
/// floor being short.
const fn commit_refusal(e: ChargeError) -> u64
{
    match e
    {
        ChargeError::Limit => memmgr_errors::LIMIT,
        ChargeError::Reserve => memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT,
    }
}

/// The committed region of the record `rec` based at `va_base`: its slot, its
/// length and the largest length it has had. An attachment is none: its pages
/// are its object's, so it is never resized
/// (services/memmgr/docs/memory-pool.md § Memory objects); nor is a region an
/// `UNREGISTER_REGION` has begun to cut ([`handle_unregister_region`]).
fn committed_region(l: &MemLedger, rec: NodeIdx, va_base: u64) -> Option<(NodeIdx, u64, u64)>
{
    l.region_based(rec, va_base).and_then(|(reg, node)| {
        if node.unregistering()
        {
            return None;
        }
        l.commitment(reg)
            .filter(|c| c.source.is_none())
            .map(|c| (reg, node.region().len, c.high_len))
    })
}

/// Grow a committed region of the calling process in place:
/// `[va_base, new_len)` from `data[0]` and `data[1]`
/// (services/memmgr/docs/ipc-interface.md § Label 12). The growth is admitted
/// and charged as a committed registration of it ([`admit_commit`]), its
/// page-table reservation against the largest length the region has had
/// ([`regrow_need`]), and the region's chunk table gains the levels the new
/// length needs. A reply that does not reach the caller undoes the growth, so a
/// caller whose call was interrupted repeats it.
fn handle_extend_region(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let va_base = req.word(0);
    let new_len = req.word(1);
    let Some((rec, (reg, len, high))) = l
        .find(req.badge)
        .and_then(|rec| committed_region(l, rec, va_base).map(|r| (rec, r)))
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if new_len == len
    {
        answer.set_status(memmgr_errors::SUCCESS);
        return;
    }
    if new_len < len || !new_len.is_multiple_of(PAGE_SIZE) || va_base.checked_add(new_len).is_none()
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    if let Err(e) = admit_commit(l, rec, regrow_need(len, high, new_len))
    {
        answer.set_status(commit_refusal(e));
        return;
    }
    // The directory levels the grown chunk table adds.
    let height = |len| {
        table_height(chunk_count(&DemandRegion {
            va_base,
            len,
            prot: 0,
            evict: Evict::Allowed,
        }))
    };
    let levels = u64::from(height(new_len).saturating_sub(height(len)));
    let mut result = l.extend_region(rec, reg, new_len);
    if result == Err(ResizeError::NoSlot) && ensure_committed_slots(l, levels, Some(reg))
    {
        result = l.extend_region(rec, reg, new_len);
    }
    let code = match result
    {
        Ok(()) => memmgr_errors::SUCCESS,
        Err(ResizeError::NoSlot) => memmgr_errors::QUOTA,
        Err(
            ResizeError::NoRegion
            | ResizeError::NotCommitted
            | ResizeError::Length
            | ResizeError::Overlap
            | ResizeError::Attached,
        ) => memmgr_errors::INVALID_ARGUMENT,
    };
    if code == memmgr_errors::SUCCESS
    {
        // As in [`handle_register_region`]: the undo takes back the growth the
        // caller did not learn of. No fault is served before it, so no run lies
        // past `len`.
        answer.set_undoable(
            IpcMessage::new(code),
            Undo::Extend {
                rec,
                reg,
                len,
                high,
            },
        );
    }
    else
    {
        answer.set_status(code);
    }
}

/// Lower the top of a committed region of the calling process toward
/// `new_len` (`data[1]`), a nonzero multiple of the demand chunk, by at most
/// `free_pool::REGION_SPAN_BYTES` (services/memmgr/docs/ipc-interface.md
/// § Label 13): unmap the pages past the step's top from the client address
/// space, then cut the chunks past it from the region's chunk table, taking
/// each run back, pooled or deferred, and releasing the commitment of the
/// pages cut; their page tables and the region's page-table reservation stay
/// (`free_pool::Ledger::shrink_region`). Replies the length now in `data[0]`;
/// the caller sends the same call again until it is `new_len`. A repeat finds
/// the region at the new length and succeeds, so an interrupted call is safe
/// to repeat.
fn handle_shrink_region(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let va_base = req.word(0);
    let new_len = req.word(1);
    let Some((rec, (reg, len, _))) = l
        .find(req.badge)
        .and_then(|rec| committed_region(l, rec, va_base).map(|r| (rec, r)))
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if new_len == 0 || !new_len.is_multiple_of(CHUNK_BYTES) || new_len > len
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    let top = free_pool::span_top(len, new_len);
    if top < len
    {
        let aspace_cap = l.aspace_cap(rec);
        // Clear the cut pages' PTEs before their runs can reach another
        // owner, as [`handle_unregister_region`] does, but keep the page
        // tables: the region's page-table reservation covers each table its
        // maps create once (`free_pool::PT_DONATION_PAGES`).
        // SAFETY: `aspace_cap` is a client address space procmgr delegated
        // (`DELEGATE_ASPACE`), never memmgr's own, so the unmap changes nothing
        // memmgr runs on.
        let _ = unsafe {
            syscall::mem_unmap(
                aspace_cap,
                va_base.saturating_add(top),
                len.saturating_sub(top) / PAGE_SIZE,
            )
        };
        recheck_deferred(l);
        // The region is committed and the step's top a smaller chunk
        // multiple, so the cut cannot be refused.
        let _ = l.shrink_region(rec, reg, top, quiescent);
    }
    answer.set(
        IpcMessage::builder(memmgr_errors::SUCCESS)
            .word(0, top)
            .build(),
    );
}

/// Discard the pages `[va, va + len)` (`data[0]`, `data[1]`) of a demand
/// region of the calling process, at most `free_pool::REGION_SPAN_BYTES` of
/// them from `va` a call (services/memmgr/docs/ipc-interface.md § Label 20):
/// check the whole range, then unmap the call's pages from the client address
/// space, keeping their page tables, and clear their chunks from the region's
/// chunk table, taking each run back, pooled or deferred; a committed region
/// keeps its commitment and promises the pages again
/// (`free_pool::Ledger::discard_range`). The next fault on a page of them
/// backs it with a zeroed run. Replies the address past the pages discarded
/// in `data[0]`; the caller sends the rest of the range from there until it
/// is `va + len`. A repeat finds nothing to take and succeeds, so an
/// interrupted call is safe to repeat.
fn handle_discard_range(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let va = req.word(0);
    let len = req.word(1);
    // Check the range before the unmap, so a refused call unmaps nothing.
    let Some(rec) = l
        .find(req.badge)
        .filter(|&rec| l.discard_region(rec, va, len).is_ok())
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let aspace_cap = l.aspace_cap(rec);
    // The call's part of the range starts on a chunk of the region, as the
    // range does, and is a chunk multiple or the whole range, so it passes the
    // check the range passed.
    let step = len.min(free_pool::REGION_SPAN_BYTES);
    // Clear the pages' PTEs before their runs can reach another owner, as
    // [`handle_shrink_region`] does, keeping the page tables: a refault maps
    // into them again, and a committed region's reservation covers each table
    // once. A run the unmap left mapped fails the quiescence check and waits
    // on the deferred list.
    // SAFETY: `aspace_cap` is a client address space procmgr delegated
    // (`DELEGATE_ASPACE`), never memmgr's own, so the unmap changes nothing
    // memmgr runs on.
    let _ = unsafe { syscall::mem_unmap(aspace_cap, va, step / PAGE_SIZE) };
    recheck_deferred(l);
    // The range was checked above, so the discard cannot be refused.
    let _ = l.discard_range(rec, va, step, quiescent, Cuts);
    answer.set(
        IpcMessage::builder(memmgr_errors::SUCCESS)
            .word(0, va.saturating_add(step))
            .build(),
    );
}

/// Chunks one `MAKE_RESIDENT` request makes resident at most, an
/// attachment's origin map counting as one: a tuning value that bounds the
/// request's turn to as many restores, each with its own bound on direct
/// reclaim, or maps, so a debugger's request delays the faults and
/// grants behind it no more than a few faults would.
const MAKE_RESIDENT_CHUNKS: u32 = 4;

/// Chunks with an entry or of an attachment, and regions with none, one
/// `MAKE_RESIDENT` request visits at most: a tuning value that bounds the turn's walk over chunks
/// that need nothing.
const MAKE_RESIDENT_VISITS: u32 = 64;

/// Make the chunk at `chunk_base` of the region `reg`, `region`, of `rec`,
/// whose address space is `aspace`, resident for `MAKE_RESIDENT`
/// ([`evict::make_resident`]). [`RESTORES`] does not count it: it is no
/// fault's restore. `false` when it fails.
fn make_resident_for_read(
    held: &mut Held,
    (rec, reg, region, chunk_base, aspace): (NodeIdx, NodeIdx, &DemandRegion, u64, u64),
    answer: &mut Answer,
) -> bool
{
    let at = evict::ChunkAt {
        rec,
        reg,
        region,
        page_base: chunk_base,
        aspace,
        home: None,
    };
    evict::make_resident(held, &at, answer.space(), &mut RestoreClock::start()).is_ok()
}

/// Make a range of a process's demand regions resident for a debugger's read
/// (services/memmgr/docs/ipc-interface.md § Label 21), doing for each page
/// what a read fault on it does when that read takes no page: each evicted
/// chunk the range meets is restored from the store, G released for its fill
/// and map, or mapped back while its eviction is in flight
/// ([`evict::make_resident`]), which counts as an
/// access in its age, and an attachment's page with no copy of its own maps
/// its origin read-only ([`resident_origin`]); a page of an ordinary region
/// no fault backed stays not present. A chunk on disk is posted
/// to the swap service to restore ahead of a fault ([`disk::post_want`]),
/// when it registered a want Notification, and passed over otherwise, as a
/// lost one is ([`free_pool::resident_path`]): memmgr reads no slot and waits
/// on no swap service. procmgr alone sends it, for a holder of its debug
/// authority. Words are `[badge, va, len]`, the process named by its memmgr
/// badge. The walk visits only the chunks that have an entry
/// ([`free_pool::Ledger::next_chunk_with_entry`]), and an attachment's
/// chunks in turn, and stops after [`MAKE_RESIDENT_CHUNKS`] chunks made
/// resident, an origin map counting as one, or [`MAKE_RESIDENT_VISITS`]
/// visits; the reply's word 0 is where it stopped, the range's end when it is
/// all done, and the sender asks again from there. Word 1 is
/// `RESIDENT_PENDING` when a chunk on disk was posted: word 0 is then the
/// first such chunk's base, or `va` when that is above it
/// ([`free_pool::pending_from`]), from which the sender asks again once the
/// swap service has had time to restore it. Word 2 is where the walk stopped,
/// past every chunk it posted, from which a sender that will wait no longer
/// asks again, leaving the posted chunks not present.
fn handle_make_resident(held: &mut Held, req: &IpcMessage, answer: &mut Answer, procmgr_badge: u64)
{
    if req.badge != procmgr_badge
    {
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }
    let (va, len) = (req.word(1), req.word(2));
    let (Some(rec), Some(end)) = (held.find(req.word(0)), va.checked_add(len))
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if len == 0
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    let aspace = held.aspace_cap(rec);
    let wants = disk::wants_registered();
    let mut at = va & !(PAGE_SIZE - 1);
    let (mut made, mut visits) = (0u32, 0u32);
    let mut pending: Option<u64> = None;
    // Each pass takes the next chunk with an entry of a region the range
    // meets, in address order, or passes a region with none from `at`, so
    // the walk visits no chunk no fault backed.
    while at < end
        && aspace != 0
        && made < MAKE_RESIDENT_CHUNKS
        && visits < MAKE_RESIDENT_VISITS
        && let Some((reg, node)) = held.region_from(rec, at)
        && node.region().va_base < end
    {
        visits = visits.saturating_add(1);
        let region_end = node.region().va_base.saturating_add(node.region().len);
        let from = at.max(node.region().va_base);
        // An attachment's page no write copied has no entry, yet a read maps
        // its origin: the walk visits each of its chunks from `from`.
        let attachment = held.attachment(reg);
        let next = if attachment.is_some()
        {
            Some(from)
        }
        else
        {
            held.next_chunk_with_entry(reg, from)
        };
        let Some(next) = next
        else
        {
            at = region_end;
            continue;
        };
        let (chunk_base, chunk_pages) = chunk_for(&node.region(), next);
        if chunk_base >= end
        {
            at = end;
            break;
        }
        let entry = held.chunk_at(reg, chunk_base);
        let path = free_pool::resident_path(&entry, wants);
        match path
        {
            ResidentPath::Restore =>
            {
                let at = (rec, reg, &node.region(), chunk_base, aspace);
                if !make_resident_for_read(held, at, answer)
                {
                    answer.set_status(memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT);
                    return;
                }
                made = made.saturating_add(1);
            }
            // The swap service reads the slot and restores the chunk ahead of
            // a fault; the reply sends the reader back here.
            ResidentPath::Want =>
            {
                if disk::post_want(held, entry.disk())
                {
                    pending.get_or_insert(chunk_base);
                }
            }
            ResidentPath::Skip | ResidentPath::PassOver =>
            {}
        }
        at = chunk_base.saturating_add(u64::from(chunk_pages).saturating_mul(PAGE_SIZE));
        // In a resident chunk of an attachment, the read maps the origin over
        // the span around `next` no copy backs, and the walk goes on from its
        // end; a page with a copy is passed.
        if let Some(att) = attachment
            && matches!(path, ResidentPath::Skip | ResidentPath::Restore)
        {
            let Ok((resume, mapped)) =
                resident_origin(held, rec, reg, &node.region(), att, next, aspace)
            else
            {
                answer.set_status(memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT);
                return;
            };
            made = made.saturating_add(u32::from(mapped));
            at = resume;
        }
    }
    // A walk that ran out of regions, or of the range, is done; one the
    // bounds stopped resumes at `at`.
    let bounded = made >= MAKE_RESIDENT_CHUNKS || visits >= MAKE_RESIDENT_VISITS;
    reply_resident(answer, va, if bounded { at.min(end) } else { end }, pending);
}

/// Reply to a `MAKE_RESIDENT` request from `va` whose walk stopped at
/// `reached`, `pending` being the base of the first chunk it posted to the
/// swap service, if any ([`handle_make_resident`]).
fn reply_resident(answer: &mut Answer, va: u64, reached: u64, pending: Option<u64>)
{
    let (from, flag) = match pending
    {
        Some(base) => (pending_from(base, va), memmgr_labels::RESIDENT_PENDING),
        None => (reached, 0),
    };
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, from)
        .word(1, flag)
        .word(2, reached)
        .build();
    answer.set(reply);
}

/// Pages one `MAKE_PRIVATE` request copies at most: a tuning value that
/// bounds the request's turn to as many copies as a few write faults make, so
/// a debugger's request delays the faults and grants behind it no more than
/// those would.
const MAKE_PRIVATE_PAGES: u32 = 16;

/// Pages of attachments, and regions that are none, one `MAKE_PRIVATE`
/// request visits at most: a tuning value that bounds the turn's walk over
/// pages that need nothing.
const MAKE_PRIVATE_VISITS: u32 = 1024;

/// Give each page of a range of a process's attachments that maps its
/// object's frame, or its zero frame, a copy of its own, for a debugger about
/// to patch it (services/memmgr/docs/ipc-interface.md § Label 30): the copy a
/// write fault in a private attachment makes ([`make_page_private`]), mapped
/// with the region's protection. A text write of `SYS_THREAD_WRITE_MEM` to an
/// object page is refused while the page maps the object's frame, which an
/// executable attachment maps with the kernel's shared-text mark
/// ([`map_origin`]; services/memmgr/docs/memory-pool.md § Memory objects,
/// Make private); the copy is the process's alone, so the write then patches
/// it alone. procmgr alone sends it, for a holder of its debug
/// authority. Words are `[badge, va, len]`, the process named by its memmgr
/// badge. Regions that are no attachment, and pages with a copy already, are
/// passed over. The walk stops after [`MAKE_PRIVATE_PAGES`] copies or
/// [`MAKE_PRIVATE_VISITS`] visits; the reply's word 0 is where it stopped, the
/// range's end when it is all done, and the sender asks again from there.
/// `MARK_NO_LEND`, procmgr only: mark the process named by its memmgr badge
/// in `data[0]` no-lend, and unlend the chunks of it lent already from the
/// address in `data[1]` on ([`free_pool::Ledger::mark_no_lend`]), visiting
/// at most [`free_pool::NO_LEND_VISITS`] regions and chunks with an entry. The
/// reply's word 0 is 1 when the walk is done, else 0 with word 1 the address
/// the sender asks again from. procmgr sends it when the process declares
/// itself undebuggable, before it removes the crash binding, and when it
/// restores one whose checkpoint declared it
/// (`services/memmgr/docs/ipc-interface.md` § Label 38: `MARK_NO_LEND`).
fn handle_mark_no_lend(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer, procmgr_badge: u64)
{
    if req.badge != procmgr_badge
    {
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }
    let step = l
        .find(req.word(0))
        .and_then(|rec| l.mark_no_lend(rec, req.word(1)));
    let (done, from) = match step
    {
        Some(free_pool::NoLendStep::Done) => (1, 0),
        Some(free_pool::NoLendStep::From(at)) => (0, at),
        None =>
        {
            answer.set_status(memmgr_errors::INVALID_ARGUMENT);
            return;
        }
    };
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, done)
        .word(1, from)
        .build();
    answer.set(reply);
}

/// `QUERY_RESIDENCY`, procmgr only: count the pages of a range of a
/// process's address space by residency state for a debugger, reading the
/// ledger and changing nothing ([`free_pool::Ledger::residency`]): no chunk
/// changes state, no age is touched and no charge moves. procmgr alone sends
/// it, for a holder of its debug authority. Words are `[badge, va, len]`, the
/// process named by its memmgr badge, `va` and `len` page-aligned and `len`
/// nonzero, and an optional fourth word naming a NUMA node `n` as `n + 1`, or
/// none as 0. The walk visits at most [`free_pool::RESIDENCY_VISITS`] regions
/// and chunks with an entry, and for a node reads the node of at most
/// [`free_pool::RESIDENCY_NODE_READS`] resident frames from the kernel, on a
/// machine of one node too, where a frame outside every range the firmware
/// gives a node is on none; the reply's word 0 is where it stopped, the
/// range's end when it is all done, from which the sender asks again, and its
/// later words the pages from `va` to there in each state and, for a node,
/// the resident ones on it (`services/memmgr/docs/ipc-interface.md` § Label
/// 39: `QUERY_RESIDENCY`).
fn handle_query_residency(l: &MemLedger, req: &IpcMessage, answer: &mut Answer, procmgr_badge: u64)
{
    if req.badge != procmgr_badge
    {
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }
    let (va, len, node) = (req.word(1), req.word(2), req.word(3));
    let nodes = NODES.load(Ordering::Relaxed);
    let aligned = va.is_multiple_of(PAGE_SIZE) && len.is_multiple_of(PAGE_SIZE) && len != 0;
    let (Some(rec), Some(end), true) = (
        l.find(req.word(0)),
        va.checked_add(len),
        aligned && node <= nodes,
    )
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let (count, stop) = match node.checked_sub(1)
    {
        None => l.residency(rec, va, end, None),
        Some(node) =>
        {
            let mut on_node =
                |cap: u64| syscall::cap_info(cap, syscall_abi::CAP_INFO_MEMORY_NODE) == Ok(node);
            l.residency(rec, va, end, Some(&mut on_node))
        }
    };
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(memmgr_labels::RESIDENCY_STOP, stop)
        .word(memmgr_labels::RESIDENCY_RESIDENT, count.resident)
        .word(memmgr_labels::RESIDENCY_EVICTING, count.evicting)
        .word(memmgr_labels::RESIDENCY_RAW, count.raw)
        .word(memmgr_labels::RESIDENCY_COMPRESSED, count.compressed)
        .word(memmgr_labels::RESIDENCY_WRITING, count.writing)
        .word(memmgr_labels::RESIDENCY_ON_DISK, count.on_disk)
        .word(memmgr_labels::RESIDENCY_LOST, count.lost)
        .word(memmgr_labels::RESIDENCY_UNBACKED, count.unbacked)
        .word(memmgr_labels::RESIDENCY_UNREGISTERED, count.unregistered)
        .word(memmgr_labels::RESIDENCY_ON_NODE, count.on_node)
        .build();
    answer.set(reply);
}

fn handle_make_private(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer, procmgr_badge: u64)
{
    if req.badge != procmgr_badge
    {
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }
    let (va, len) = (req.word(1), req.word(2));
    let (Some(rec), Some(end)) = (l.find(req.word(0)), va.checked_add(len))
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if len == 0
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    // With no delegated address space no fault mapped anything to copy.
    let aspace = l.aspace_cap(rec);
    let mut at = va & !(PAGE_SIZE - 1);
    let (mut made, mut visits) = (0u32, 0u32);
    // Each pass takes the next region the range meets, in address order, and
    // walks its pages in the range when it is an attachment.
    while at < end
        && aspace != 0
        && made < MAKE_PRIVATE_PAGES
        && visits < MAKE_PRIVATE_VISITS
        && let Some((reg, node)) = l.region_from(rec, at)
        && node.region().va_base < end
    {
        visits = visits.saturating_add(1);
        let region_end = node.region().va_base.saturating_add(node.region().len);
        let Some(att) = l.attachment(reg)
        else
        {
            at = region_end;
            continue;
        };
        let stop = region_end.min(end);
        at = at.max(node.region().va_base);
        while at < stop && made < MAKE_PRIVATE_PAGES && visits < MAKE_PRIVATE_VISITS
        {
            match make_page_private(l, rec, aspace, reg, &node.region(), att, at)
            {
                Ok(true) => made = made.saturating_add(1),
                Ok(false) =>
                {}
                Err(label) =>
                {
                    answer.set_status(label);
                    return;
                }
            }
            visits = visits.saturating_add(1);
            at = at.saturating_add(PAGE_SIZE);
        }
    }
    // A walk that ran out of regions, or of the range, is done; one the
    // bounds stopped resumes at `at`.
    let reached = if made < MAKE_PRIVATE_PAGES && visits < MAKE_PRIVATE_VISITS
    {
        end
    }
    else
    {
        at.min(end)
    };
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, reached)
        .build();
    answer.set(reply);
}

/// Give the page `page_base` of the attachment `att`, region `reg` of `rec`,
/// a copy of its own unless it holds one already: the write path of
/// [`attachment_fault`] over that one page, recorded on its chunk as a fault's
/// run is. A shared attachment promised no data page, so the copy's page is
/// promised first (`free_pool::Ledger::promise_copy`), against the free
/// pages a commitment may still promise less the growth floor; the copy then
/// draws it, as a private attachment's copy draws the page its attach
/// promised. Whether a copy was made.
///
/// # Errors
/// The label of the error reply: as a committed `REGISTER_REGION`'s refusal
/// for a page the promise refuses, `QUOTA` when the arena cannot grow, and
/// `OUT_OF_MEMORY_BEST_EFFORT` when the copy could not be made, mapped or
/// recorded.
fn make_page_private(
    l: &mut MemLedger,
    rec: NodeIdx,
    aspace_cap: u64,
    reg: NodeIdx,
    region: &DemandRegion,
    att: Attachment,
    page_base: u64,
) -> Result<bool, u64>
{
    let (chunk_base, chunk_pages) = chunk_for(region, page_base);
    // The page lies in its chunk, below `DEMAND_CHUNK_PAGES`.
    let page = u32::try_from(page_base.saturating_sub(chunk_base) / PAGE_SIZE).unwrap_or(0);
    if l.chunk_at(reg, page_base)
        .unbacked_span(page, chunk_pages)
        .is_none()
    {
        return Ok(false);
    }
    let need = l.back_slots(reg, page_base);
    if !ensure_committed_slots(l, need, Some(reg))
    {
        return Err(memmgr_errors::QUOTA);
    }
    let reserve = l.growth_floor(pool_total_pages());
    l.promise_copy(rec, reg, reserve).map_err(commit_refusal)?;
    let target = FaultTarget {
        rec,
        aspace_cap,
        prot: region.prot,
        span: (page_base, page_base.saturating_add(PAGE_SIZE)),
        page_base,
        held: need,
        committed: Some(reg),
        charged: false,
        cache: NODE_NULL,
        home: None,
        further: Further::NONE,
        superpage: None,
        reserved: None,
    };
    let Ok(frame) = private_copy_locked(l, &target, region, att)
    else
    {
        l.unpromise_copy(reg);
        return Err(memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT);
    };
    if !ensure_committed_slots(l, need, Some(reg)) || l.back_chunk(rec, reg, frame).is_err()
    {
        release_unmapped_chunk(l, rec, aspace_cap, frame);
        l.unpromise_copy(reg);
        return Err(memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT);
    }
    Ok(true)
}

/// Unregister a demand-paged region for the calling process, reclaiming every
/// frame memmgr mapped inside it, at most `free_pool::REGION_SPAN_BYTES` of it
/// from its top a call (services/memmgr/docs/ipc-interface.md § Label 9).
///
/// Attributed by `req.badge`; words are `[va_base, len_bytes]`. The range must
/// match a previously [`handle_register_region`]'d region exactly, or be the
/// range an earlier call of the same unregistration named, which marked the
/// region and cut its top (`free_pool::Ledger::region_to_unregister`). memmgr
/// unmaps the call's span from the child `AddressSpace`, returns each run on
/// the span's chunks to the pool (or to the deferred list when it is not
/// quiescent) and cuts them from the region's chunk table; the call that cuts
/// the last of it frees the table and the region
/// (`free_pool::Ledger::cut_region`). The reverse of registration plus the
/// frames [`handle_fault`] mapped. Reply: [`memmgr_errors::SUCCESS`] with the
/// region's length left in `data[0]`, 0 once it is freed, the caller sending
/// the same call again until then; or `INVALID_ARGUMENT` (unknown badge or no
/// region the range names).
fn handle_unregister_region(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let va_base = req.word(0);
    let len = req.word(1);

    let Some((rec, (reg, have))) = l
        .find(req.badge)
        .and_then(|rec| l.region_to_unregister(rec, va_base, len).map(|r| (rec, r)))
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let left = free_pool::span_top(have, 0);
    if left > 0
    {
        l.mark_unregistering(reg);
    }
    let aspace_cap = l.aspace_cap(rec);
    // Tear down the span from the region's top down to `left` in the child AS
    // in one call: clear its leaf PTEs and reclaim the page tables it leaves
    // empty to the child's PT growth pool, a table the span shares with the
    // pages below once a later call clears the last of them. Done before
    // re-pooling the backing frames so no frame is re-handed to a future
    // fault before its PTE clears.
    // SAFETY: `aspace_cap` is a client address space procmgr delegated
    // (`DELEGATE_ASPACE`), never memmgr's own, so the unmap changes nothing
    // memmgr runs on.
    let _ = unsafe {
        syscall::mem_unmap_reclaim(
            aspace_cap,
            va_base.saturating_add(left),
            have.saturating_sub(left) / PAGE_SIZE,
        )
    };
    recheck_deferred(l);
    // Cut the span's chunks, taking back each run on them, and free the
    // region with the last. `left` is 0 or a chunk multiple below the length,
    // so the cut cannot be refused.
    let _ = l.cut_region(rec, reg, left, quiescent, Cuts);
    answer.set(
        IpcMessage::builder(memmgr_errors::SUCCESS)
            .word(0, left)
            .build(),
    );
}

/// Procmgr-only: store a demand-paged child's delegated `AddressSpace` cap so
/// [`handle_fault`] can map backing frames into it. Keyed by the child's
/// memmgr badge in `data[0]`; the cap arrives in `caps[0]`, which [`dispatch`]
/// passes as `caps` (it has already deleted any cap after it).
fn handle_delegate_aspace(
    l: &mut MemLedger,
    req: &IpcMessage,
    caps: &[u64],
    answer: &mut Answer,
    procmgr_badge: u64,
)
{
    if req.badge != procmgr_badge
    {
        delete_caps(caps);
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }
    let child_badge = req.word(0);
    let Some(&as_cap) = caps.first()
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let Some(rec) = l.find(child_badge)
    else
    {
        let _ = syscall::cap_delete(as_cap);
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    // Replace any prior delegation, dropping the stale cap.
    let prior = l.aspace_cap(rec);
    if prior != 0
    {
        let _ = syscall::cap_delete(prior);
    }
    l.set_aspace_cap(rec, as_cap);
    answer.set_status(memmgr_errors::SUCCESS);
}

/// Why [`handle_fault`] declined a fault: the low 32 bits of the decline-reason
/// word its reply carries in data word 0 ([`decline_fault`]): a
/// `FAULT_REPLY_FORWARD`, whose word the kernel hands to the exception handler
/// as the forwarded message's data word 4, or prints in its kill diagnostic
/// when none is bound, or, for [`FaultDecline::NotVm`], a `FAULT_REPLY_KILL`,
/// whose word it prints (docs/fault-handling.md § Reply). The values
/// are memmgr's wire contract, tabled in
/// `services/memmgr/docs/ipc-interface.md` § Kernel-origin fault message.
#[derive(Clone, Copy)]
#[repr(u32)]
enum FaultDecline
{
    /// The fault is not a `FAULT_KIND_VM` fault.
    NotVm = 1,
    /// No process record carries the fault's badge.
    UnknownProcess = 2,
    /// The faulting address lies in no registered region of the process.
    NoRegion = 3,
    /// The region's protection refuses the faulting access.
    AccessRefused = 4,
    /// procmgr has delegated no address space for the process.
    NoAspace = 5,
    /// The metadata arena could not grow for the slots recording the run
    /// takes: its descriptor, and the chunk's path in the region's chunk
    /// table.
    NoArenaSlot = 6,
    /// The free pool holds no page to back the faulting page: for a fault in
    /// an uncommitted region, it is empty, even after the deferred runs were
    /// rechecked, or every free page it holds is in the growth floor and the
    /// process's budget node is outside the system reserve; for any fault, the
    /// split of a run larger than the pages to back failed. A fault in a
    /// committed region whose draw finds no page is [`Self::CommitOverrun`].
    NoFreePage = 7,
    /// The run could not be recorded on its chunk in the region's chunk
    /// table.
    FrameRecord = 8,
    /// The kernel's zero of the run failed ([`zero_run`]), or its write of
    /// the run's content ([`write_pages`]), or a map of the run into the
    /// process failed, after memmgr funded the
    /// address space's page-table pool as often as [`PT_FUND_ROUNDS`] allows
    /// when the failure was an exhausted pool; the high 32 bits of the reason
    /// word carry the magnitude of its `SyscallError`.
    MapFailed = 9,
    /// Backing the faulting page, or the faulting page and the least
    /// page-table funding its map needs ([`back_fault_span`]), would take the
    /// subtree of the process's budget node, or of an ancestor, over its max;
    /// or, for a chunk memmgr is evicting, holds raw or evicted, the page-table
    /// funding the map of its runs needs would, past what a committed region's
    /// page-table reservation still holds (`evict::map_runs`)
    /// (services/memmgr/docs/memory-pool.md § Distribution policy).
    BudgetLimit = 10,
    /// A commit overrun: the faulting page lies in a committed region, or its
    /// chunk is an evicted chunk of one, whose pages `promised` holds, and the
    /// free pool has no frame for it even after memmgr evicted victims in its
    /// turn ([`evict::draw_room`]); while a swap service has registered
    /// swap slots, a process outside the system reserve finds only the frames
    /// above the committed draws' floor. Only registered swap slots, or memmgr's own
    /// metadata taking the free pages `promised` counts, make it reachable
    /// (services/memmgr/docs/memory-pool.md § Commit, Overcommit).
    CommitOverrun = 11,
    /// The faulting page's chunk is on disk, its pages in a swap slot only
    /// (services/memmgr/docs/memory-pool.md § Disk tier): detail
    /// [`disk::DETAIL_UNREGISTERED`] when no swap service is registered to
    /// restore it, [`disk::DETAIL_LOST`] when its slot's bytes failed
    /// authentication and the chunk is lost, and 3 when memmgr's `CSpace` had
    /// no slot for the copy of the swap service's endpoint that a redirect
    /// names, the chunk still on disk.
    OnDiskChunk = 12,
}

/// Decline the fault, with data word 0 the reason word: `reason` in its low
/// 32 bits and `detail` (the failed syscall's error magnitude, or 0) in its
/// high 32. A virtual-memory fault is declined with `FAULT_REPLY_FORWARD`:
/// the kernel hands it, with the reason word, to the faulting thread's
/// exception handler (the crash endpoint procmgr binds, for a report before
/// the kill), and with none bound the forward is a `FAULT_REPLY_KILL`
/// carrying the same reason word (docs/fault-handling.md § Reply). A fault of
/// another kind ([`FaultDecline::NotVm`]), which the exception class's own
/// handler already received if one is bound, is declined with
/// `FAULT_REPLY_KILL`. memmgr depends on no handler it forwards to: the
/// reply never blocks.
pub(crate) fn decline_fault(answer: &mut Answer, reason: FaultDecline, detail: u64)
{
    let word = (detail << 32) | u64::from(reason as u32);
    let label = if matches!(reason, FaultDecline::NotVm)
    {
        syscall_abi::FAULT_REPLY_KILL
    }
    else
    {
        syscall_abi::FAULT_REPLY_FORWARD
    };
    let reply = IpcMessage::builder(label).word(0, word).build();
    answer.set(reply);
}

/// Admit as much of a demand fault's span of `span_pages` as the budget node of
/// `rec` takes ([`admissible`]): the span, clamped to the headroom under the
/// max of the node and its ancestors and to the free pages outside `promised`
/// above, for a node outside the reserve, the growth floor. A fault in a
/// committed region is admitted without that, since its commitment carries the
/// span's charge and `promised` its pages: it draws from `promised`, the span
/// clamped to the frames the draw may take, which memmgr evicts victims for
/// when they are short ([`evict::draw_room`]). Then select the run that backs
/// those pages: one covering them, else the largest free run. The span is a
/// fault-around preference, so the fault is declined only when not even the
/// faulting page is admitted: [`FaultDecline::BudgetLimit`] at a max,
/// [`FaultDecline::NoFreePage`] at the growth floor or when the selection
/// fails (a split, after a draw found a page), and
/// [`FaultDecline::CommitOverrun`] for a committed draw that finds no frame.
/// `reserved` is whether the faulting chunk is reserved, when the caller
/// read it in this hold ([`select_fault_pages`]).
fn select_fault_run(
    l: &mut MemLedger,
    target: &FaultTarget,
    span_pages: u32,
    reserved: Option<bool>,
) -> Result<FrameDesc, FaultDecline>
{
    if let Some(reg) = target.committed
    {
        // The chunk the fault backs, which its own draw does not evict.
        let spare = l
            .region_for(target.rec, target.page_base)
            .map(|(_, region)| (reg, chunk_for(&region, target.page_base).0));
        // The span is a preference: the draw evicts only for the faulting page.
        let room = evict::draw_room(l, target.rec, u64::from(span_pages), 1, spare);
        // At most `span_pages`, so it fits a `u32`.
        let pages = u32::try_from(room).unwrap_or(span_pages);
        if pages == 0
        {
            return Err(FaultDecline::CommitOverrun);
        }
        // The draw found a free page a selection reaches (a refill in flight
        // holds none of its room), so a selection can fail only to split a
        // run, as an uncommitted fault's can.
        return select_fault_pages(l, target, pages, reserved);
    }
    let admitted = admissible(l, target.rec, u64::from(span_pages));
    match admitted
    {
        Ok(pages) =>
        {
            // At most `span_pages`, so it fits a `u32`.
            let pages = u32::try_from(pages).unwrap_or(span_pages);
            select_fault_pages(l, target, pages, reserved)
        }
        Err(ChargeError::Limit) => Err(FaultDecline::BudgetLimit),
        Err(ChargeError::Reserve) => Err(FaultDecline::NoFreePage),
    }
}

/// The run of `pages` admitted pages a fault backs, at no address yet: a
/// whole reserved chunk's part of its window's run `W`
/// ([`free_pool::Ledger::take_reserved_chunk`]), or the faulting chunk's of
/// a superpage window its fault opens ([`reserve_superpage`])
/// (services/memmgr/docs/memory-pool.md § Superpage windows), each on `W`'s
/// cap at its offset ([`FrameDesc::cap_offset`]), else one from the
/// faulting thread's cache when it holds one (§ Per-CPU caches), else one
/// covering run of the pool's, else the largest. A part of a reserved chunk,
/// and a reserved chunk off `NORMAL`, release its window first
/// ([`free_pool::Ledger::release_reserved_chunk`]); a reserved chunk is
/// taken from its window whatever node the receiving thread is on.
/// Whether the chunk is reserved is `reserved`, read in this hold from the
/// chunk's entry ([`FaultTarget::reserved`]), else read from the table as it
/// stands, so a retry after an undo that gave the chunk back to its window
/// finds it reserved. [`FaultDecline::NoFreePage`] when the selection fails.
fn select_fault_pages(
    l: &mut MemLedger,
    target: &FaultTarget,
    pages: u32,
    reserved: Option<bool>,
) -> Result<FrameDesc, FaultDecline>
{
    if let Some(reg) = target.superpage
    {
        let reserved = l.reserved_as_read(reg, target.page_base, reserved);
        // Off NORMAL a reserved window goes back to the pool rather than
        // be completed into one the kernel would promote.
        if pages != DEMAND_CHUNK_PAGES || current_pressure() != PressureLevel::Normal
        {
            if reserved
            {
                l.release_reserved_chunk(reg, target.page_base, Cuts);
            }
        }
        else if let Some(frame) = reserved
            .then(|| l.take_reserved_chunk(reg, target.page_base))
            .flatten()
            .or_else(|| reserve_superpage(l, target, reg, target.page_base))
        {
            return Ok(frame);
        }
    }
    if pages == DEMAND_CHUNK_PAGES
        && let Some(run) = l.pool.cache_pop(&mut l.arena, target.cache)
    {
        return Ok(run_frame(run, DEMAND_CHUNK_PAGES));
    }
    if NODES.load(Ordering::Relaxed) > 1
        && let Some(home) = target.home
    {
        return select_fault_pages_near(l, pages, home).map(|grant| grant_frame(&grant));
    }
    select(l, pages, Fit::Contiguous)
        .or_else(|_| select(l, pages, Fit::UpTo))
        .map(|grant| grant_frame(&grant))
        .map_err(|_| FaultDecline::NoFreePage)
}

/// The run of the first entry of `grant`, on a cap of its own, at no
/// address yet.
fn grant_frame(grant: &Grant) -> FrameDesc
{
    let (cap_slot, page_count, phys_base) = grant.entries[0];
    FrameDesc {
        cap_slot,
        page_count,
        phys_base,
        ..FrameDesc::EMPTY
    }
}

/// The free run `run` of `pages` pages, on a cap of its own, at no address
/// yet.
fn run_frame(run: FreeRun, pages: u32) -> FrameDesc
{
    FrameDesc {
        cap_slot: run.cap_slot,
        page_count: pages,
        phys_base: run.phys_base,
        ..FrameDesc::EMPTY
    }
}

/// Return the run `frame` of a fault, which no chunk of the region `reg`
/// records and nothing maps, to where it was taken from: a chunk's part of
/// its superpage window's run `W` to its window, the chunk reserved again
/// ([`free_pool::Ledger::return_window_chunk`];
/// services/memmgr/docs/memory-pool.md § Superpage windows), any other run
/// to the pool.
fn give_back_run(l: &mut MemLedger, reg: NodeIdx, frame: &FrameDesc)
{
    if frame.in_window()
    {
        let _ = l.return_window_chunk(reg, frame);
        return;
    }
    insert_run(
        l,
        FreeRun {
            cap_slot: frame.cap_slot,
            page_count: u64::from(frame.page_count),
            phys_base: frame.phys_base,
        },
    );
}

/// [`select_fault_pages`]'s pool selection on a machine of more than one
/// node, in the node order from class `home` ([`select_near_at`]). Out of
/// line, so the one-node fault path keeps its code.
#[inline(never)]
fn select_fault_pages_near(l: &mut MemLedger, pages: u32, home: u16)
-> Result<Grant, FaultDecline>
{
    select_near_at(l, pages, Fit::Contiguous, home)
        .or_else(|_| select_near_at(l, pages, Fit::UpTo, home))
        .map_err(|_| FaultDecline::NoFreePage)
}

/// The run of the whole chunk at `base` in region `reg`, the faulting
/// chunk of `target` or a further one of its window, when its fault opens
/// the chunk's superpage window (services/memmgr/docs/memory-pool.md
/// § Superpage windows): at NORMAL, in an uncommitted region with no
/// attachment, whose window lies whole in it with no chunk entry
/// ([`free_pool::Ledger::window_clear`]), one run `W` of a superpage
/// starting at an aligned physical address is taken off the pool from the
/// fault's window class alone, its thread's node's or, on a node with no
/// memory, the nearest one's with memory ([`window_class`],
/// [`free_pool::FreePool::take_superpage`]), and kept whole under its one
/// cap: every other chunk of the window is reserved on it
/// ([`free_pool::Ledger::reserve_window`]), and the chunk's run is its part
/// of `W`, on `W`'s cap at its offset. Each later fault of the window
/// takes its own chunk's part with no split. With
/// `free_pool::RESERVING_WINDOWS_MAX` windows holding a reserved chunk, the
/// oldest that can be released is released first
/// ([`free_pool::Ledger::window_room`]). `None`, the pool unchanged but for
/// that release, when the window is not one to open, the chain of windows has
/// no room, the arena cannot hold its records and the release's runs, the
/// class holds no aligned
/// superpage, or a split taking `W` off the pool is refused.
fn reserve_superpage(
    l: &mut MemLedger,
    target: &FaultTarget,
    reg: NodeIdx,
    base: u64,
) -> Option<FrameDesc>
{
    let win = base & !(SUPERPAGE_BYTES - 1);
    if target.committed.is_some()
        || target.charged
        || current_pressure() != PressureLevel::Normal
        || l.attachment(reg).is_some()
        || !l.window_clear(reg, win)
    {
        return None;
    }
    // At the bound, the release that makes room files up to
    // `SUPERPAGE_CHUNKS / 2` runs into the pool, one for each stretch of
    // reserved chunks between held ones, each in a slot of its own when it
    // merges with no neighbour.
    let release = if l.pool.chained_windows() >= free_pool::RESERVING_WINDOWS_MAX
    {
        u64::from(free_pool::SUPERPAGE_CHUNKS / 2)
    }
    else
    {
        0
    };
    let need = l.window_slots(reg, win);
    if !ensure_slots(l, need.saturating_add(release)) || !l.window_room(Cuts)
    {
        return None;
    }
    let class = window_class(l, target.home);
    let run = l.pool.take_superpage(&mut l.arena, class, split)?;
    l.reserve_window(reg, base, run)
}

/// The window class of the receive thread whose node class is `home`
/// (`free_pool::FreePool::window_class`): the class the superpage windows
/// its faults open take their runs from (services/memmgr/docs/memory-pool.md
/// § Superpage windows). Its order is rebuilt from the kernel's distances
/// ([`home_order`]) only for a node with no memory. Class 0 for a fault that
/// names no thread's node, and on a machine of one node.
// Out of line, so its callers' fast paths do not hoist the class lookup's
// setup into every fault: they need it only for a window that opens.
#[inline(never)]
fn window_class(l: &MemLedger, home: Option<u16>) -> u8
{
    l.pool.window_class(home.unwrap_or(0), home_order)
}

/// Service a kernel-synthesized page fault for a demand-paged process.
///
/// `req.badge` is the derivation badge of the Endpoint cap bound by
/// `SYS_THREAD_SET_FAULT_HANDLER` (procmgr binds the process's own badged
/// memmgr cap on its main thread, and the runtime copies that binding onto each
/// thread it spawns with `SYS_THREAD_INHERIT_FAULT_HANDLER`), so attribution
/// rests on the derivation-locked badge
/// (`services/memmgr/docs/ipc-interface.md` § Badge Discipline). Words are
/// `[kind, faulting_va, access, ip]` (same document, § Kernel-origin fault
/// message (`FAULT_LABEL`)). On a VM fault whose address lies in a registered
/// region of a process with a delegated address space, memmgr backs the
/// fault's window ([`window_target`]): the part of the [`chunk_for`] chunk
/// containing the faulting page that no earlier run backs and the window
/// keeps, with one contiguous Memory cap of up to `DEMAND_CHUNK_PAGES` pages,
/// and each whole further chunk of a stream's window with a cap of its own
/// ([`take_further`]), each zeroed ([`zero_run`]), and replies
/// [`syscall_abi::FAULT_REPLY_RESUME`]; a fault on a page an earlier run
/// backed is resumed without backing. When no
/// free run covers that part, the largest free run backs the pages around the
/// faulting one ([`fault_window`]), and the process's budget node bounds the
/// span backed ([`select_fault_run`], [`back_fault_span`], which holds G for
/// the bookkeeping alone and writes and maps the run with G released), so a
/// fault fails for
/// want of memory only when the process may take not even the faulting page,
/// or, when the map needs page-table funding, not the faulting page and the
/// least donation beside it
/// (services/memmgr/docs/memory-pool.md § Demand faults). Backing whole
/// chunks bounds cap-slot consumption (one cap per chunk of a stream on an
/// unfragmented pool); a sparse region's isolated faults take one per page. The page tables the map needs come from the client
/// address space's own pool; when that pool is exhausted, memmgr funds it and
/// maps again ([`map_client_chunk`]), so a region's fault does not depend on
/// the client having funded the pool in advance. Every other VM case —
/// unknown process, address outside every region, an access the region's
/// protection does not grant ([`region_grants`]), no delegated AS, or any
/// allocation/map failure — replies [`syscall_abi::FAULT_REPLY_FORWARD`],
/// preserving default segfault semantics once the exception handler, if
/// any, has seen the fault, and a non-VM fault replies
/// [`syscall_abi::FAULT_REPLY_KILL`]; each with the [`FaultDecline`] that
/// refused it in data word 0 ([`decline_fault`]).
///
/// The run is recorded on its chunk's entry in the region's chunk table
/// ([`free_pool::Ledger::back_chunk`]; reclaimed on `PROCESS_DIED` /
/// `UNREGISTER_REGION`), and each page-table run memmgr donates for it on the
/// process record (reclaimed on `PROCESS_DIED`); `pool_total` is unchanged
/// because the pages were already owned — they move from a free run to the
/// process. The fault reads the chunk's entry, never the runs the process
/// holds (services/memmgr/docs/memory-pool.md § Chunk table). A declined
/// fault's run is unmapped before it returns to the pool
/// ([`release_unmapped_chunk`]).
///
/// A fault in an attachment (§ Memory objects) maps its object's pages, or
/// its zero frame, read-only, and a write to a private one gives the page a
/// copy of its own, or for the zero object backs the span as in any committed
/// region ([`attachment_fault`]).
fn handle_fault(held: &mut Held, req: &IpcMessage, answer: &mut Answer)
{
    held.set_kind(HoldKind::FaultTake);
    let l: &mut MemLedger = held;
    if req.word(0) != syscall_abi::FAULT_KIND_VM
    {
        decline_fault(answer, FaultDecline::NotVm, 0);
        return;
    }
    let va = req.word(1);
    let page_base = va & !(PAGE_SIZE - 1);

    let Some((rec, reg, region)) = fault_region(l, req.badge, va, answer)
    else
    {
        return;
    };
    // A write or fetch the region's protection refuses faults again on every
    // resume, backed or not: decline it.
    if !region_grants(&region, req.word(2))
    {
        decline_fault(answer, FaultDecline::AccessRefused, 0);
        return;
    }
    let aspace_cap = l.aspace_cap(rec);
    if aspace_cap == 0
    {
        decline_fault(answer, FaultDecline::NoAspace, 0);
        return;
    }
    // An evicting, compressed or writing chunk is made resident whole first: its
    // runs mapped back, or its pages restored from the store
    // (services/memmgr/docs/memory-pool.md § Eviction, States). Every backed
    // page of it is then mapped, and a fault on an unbacked page of it backs
    // that page as on any resident chunk. A fault on a chunk on disk is
    // redirected to the swap service, which reads its slot and hands memmgr
    // the bytes (`SWAP_RESTORE`), or declined with no swap service or for a
    // lost chunk (§ Disk tier): memmgr reads no slot itself.
    let current = l.chunk_at(reg, page_base);
    let path = free_pool::fault_path(&current, disk::registered());
    if disk::reply_fault(l, path, current.disk(), answer)
    {
        return;
    }
    if matches!(
        path,
        free_pool::FaultPath::Remap | free_pool::FaultPath::RestoreFromStore
    )
    {
        // A restore releases G for its fill and map, its process's stripe
        // held throughout; its holds of G are counted (`RESTORES`).
        let at = evict::ChunkAt {
            rec,
            reg,
            region: &region,
            page_base,
            aspace: aspace_cap,
            home: Some(answer.order.home()),
        };
        let mut clock = RestoreClock::start();
        let made = evict::make_resident(held, &at, answer.space(), &mut clock);
        clock.count();
        if let Err((reason, detail)) = made
        {
            decline_fault(answer, reason, detail);
            return;
        }
    }
    let l: &mut MemLedger = held;
    // The part of the faulting page's chunk no earlier run backs. None: the
    // page itself is backed, because another thread's fault on it was served
    // first, and that mapping satisfies this granted access. Resume. Else
    // back the span with one Memory cap: one run covering the span, else, on
    // a fragmented pool, the largest free run, mapped over the part of the
    // span around the faulting page (services/memmgr/docs/memory-pool.md
    // § Demand faults).
    let found = fault_target(l, rec, reg, &region, page_base, aspace_cap, &answer.slots);
    let (mut target, mut span_pages) = match found
    {
        Ok(Some(found)) => found,
        Ok(None) =>
        {
            answer.set_status(syscall_abi::FAULT_REPLY_RESUME);
            return;
        }
        Err((reason, detail)) =>
        {
            decline_fault(answer, reason, detail);
            return;
        }
    };
    target.cache = answer.cache;
    target.home = Some(answer.order.home());
    target.superpage = Some(reg);
    if held.attachment(reg).is_none()
        && let Some(pages) = window_target(held, reg, &region, &mut target)
    {
        span_pages = pages;
    }
    let slots = &mut answer.slots;
    match serve_span(held, &target, &region, reg, req.word(2), span_pages, slots)
    {
        Ok(()) =>
        {
            // The run is mapped, and G is held again for the unpin and the
            // turn's tail.
            held.set_kind(HoldKind::FaultEnd);
            answer.set_status(syscall_abi::FAULT_REPLY_RESUME);
        }
        Err((reason, detail)) => decline_fault(answer, reason, detail),
    }
}

/// The record and region slots of the process whose badge is `badge` and
/// of its region holding `va`, and the region: those the turn's section
/// with G held shared found (`found`, [`record_shared`]), else found by a
/// lookup. The faulting process's stripe, held since that section, keeps
/// them the process's own across the release of G between, since only a
/// request on that stripe removes the process's record or one of its regions
/// (services/memmgr/docs/memory-pool.md § Concurrency). `None` when the
/// fault is declined: from a process memmgr does not track, or at an address
/// in none of its regions.
fn fault_region(
    l: &mut MemLedger,
    badge: u64,
    va: u64,
    answer: &mut Answer,
) -> Option<(NodeIdx, NodeIdx, DemandRegion)>
{
    if let Some((rec, reg)) = answer.found.take()
        && let Some(region) = l.region(reg)
    {
        debug_assert!(
            l.find(badge) == Some(rec) && l.region_for(rec, va).map(|(r, _)| r) == Some(reg),
            "a fault's record and region changed while its stripe was held"
        );
        return Some((rec, reg, region));
    }
    let Some(rec) = l.find_front(badge)
    else
    {
        decline_fault(answer, FaultDecline::UnknownProcess, 0);
        return None;
    };
    let Some((reg, region)) = l.region_for(rec, va)
    else
    {
        decline_fault(answer, FaultDecline::NoRegion, 0);
        return None;
    };
    Some((rec, reg, region))
}

/// What the section of a demand fault with G held shared left its turn
/// ([`shared_fault`]).
#[derive(Clone, Copy)]
enum SharedFault
{
    /// The message is not the common demand fault, or its admission
    /// refused it: nothing changed, and the turn serves it under an exclusive
    /// hold ([`dispatch`]), which declines it, clamps it or backs it as
    /// [`handle_fault`] does.
    Escalate,
    /// The fault is served: its run mapped, its chunk unpinned and its reply
    /// set. `tail`: the turn's tail has work to do, so the reply was sent
    /// alone and the stripe released, and the tail runs under an exclusive
    /// hold ([`exclusive_turn`]).
    Served
    {
        tail: bool
    },
    /// The window's runs ([`Answer::runs`]) are recorded on their chunks,
    /// charged and pinned,
    /// but a zero ([`Placing::Prepare`]), which maps nothing, or a map
    /// ([`Placing::Map`], indexed across the runs' maps) failed with G
    /// released; the turn ends the fault under an exclusive hold
    /// ([`place_unplaced`]).
    Unplaced(SharedRun, Placing<i64>),
}

/// The fault whose window's runs [`record_shared`] recorded with G held
/// shared, the runs themselves in [`Answer::runs`].
#[derive(Clone, Copy)]
struct SharedRun
{
    /// The faulting process's record.
    rec: NodeIdx,
    /// The region's slot.
    reg: NodeIdx,
    /// The process's delegated address space.
    aspace_cap: u64,
    /// The region's protection.
    prot: u64,
}

/// Serve the demand fault `req` with G held shared, marking reader slot
/// `slot` (services/memmgr/docs/memory-pool.md § Demand faults,
/// § Concurrency): at NORMAL, a VM fault carrying no cap, on an unbacked
/// chunk of an uncommitted region that its window covers whole, backed by a
/// run of this thread's cache, takes no exclusive hold of G, nor do the
/// further chunks of its window that the cache serves. Under a shared hold
/// the runs are recorded on their chunks, charged and pinned
/// ([`record_shared`]); with no hold each is zeroed ([`zero_run`]), and then
/// each mapped; under a shared hold again their chunks are unpinned and the
/// turn's tail read for work ([`tail_due`]). The faulting process's stripe
/// is held throughout. A fault it does not serve goes to an exclusive hold
/// with nothing changed, so
/// every decline, clamp and fault-around is [`handle_fault`]'s. It takes no
/// slot of memmgr's `CSpace`: its run's cap was made by the refill that
/// filled the cache, under an exclusive hold, and its zero and map derive
/// none, so the headroom read skips its turn ([`Answer::next_request`]).
fn shared_fault(req: &IpcMessage, answer: &mut Answer, slot: usize) -> SharedFault
{
    // A forged fault message's caps are deleted under the exclusive hold
    // (`dispatch`).
    if req.label != syscall_abi::FAULT_LABEL
        || req.word(0) != syscall_abi::FAULT_KIND_VM
        || !req.caps().is_empty()
        || answer.cache == NODE_NULL
        || current_pressure() != PressureLevel::Normal
    {
        return SharedFault::Escalate;
    }
    let held = read_ledger(slot, HoldKind::FaultTake);
    let Some(run) = record_shared(&held, req, answer)
    else
    {
        return SharedFault::Escalate;
    };
    drop(held);
    let frames = answer.runs.frames();
    let jobs = window_jobs(frames, run.prot);
    // Write the runs before the process can read them (services/memmgr/docs/
    // memory-pool.md § Frame contents), each before the first map, so a zero
    // that fails leaves nothing mapped.
    let placed = frames
        .iter()
        .try_for_each(zero_frame)
        .map_err(Placing::Prepare)
        .and_then(|()| {
            run_map_jobs(run.aspace_cap, jobs.get(..frames.len()).unwrap_or(&[]), 0)
                .map_err(|(index, e)| Placing::Map(index, e))
        });
    if let Err(failure) = placed
    {
        return SharedFault::Unplaced(run, failure);
    }
    let held = read_ledger(slot, HoldKind::FaultEnd);
    // SAFETY: as in record_shared: this thread holds G shared and the
    // faulting process's stripe.
    unsafe { held.unpin_shared_runs(run.rec, run.reg, &answer.runs) };
    answer.set_status(syscall_abi::FAULT_REPLY_RESUME);
    let tail = tail_due(&held, answer);
    drop(held);
    if tail
    {
        answer.flush_unheld();
    }
    SharedFault::Served { tail }
}

/// Section A of a fault served with G held shared ([`shared_fault`]): find
/// the faulting process and region, and record the runs of the fault's window
/// on their chunks ([`free_pool::Ledger::fault_shared_window`]) and in
/// [`Answer::runs`], with the
/// admission `admissible` reads, the growth floor its reserve, the window's
/// further chunks only at NORMAL ([`last_pressure_state`]); then send the limit event
/// of each node of the process's chain at its max, as a section's end does
/// ([`signal_limits`]). `None` when the fault is not one a shared hold
/// serves, or the admission refused it; nothing changed then.
fn record_shared(l: &MemLedger, req: &IpcMessage, answer: &mut Answer) -> Option<SharedRun>
{
    let va = req.word(1);
    let rec = l.find(req.badge)?;
    let (reg, region) = l.region_for(rec, va)?;
    // From here every decline sends the fault to an exclusive hold, which
    // takes the record and region found here ([`fault_region`]).
    answer.found = Some((rec, reg));
    // A committed region's fault stays exclusive (`fault_shared`): decline it
    // before the reads only an admission needs.
    if l.is_committed(reg)
    {
        return None;
    }
    let aspace_cap = l.aspace_cap(rec);
    if !region_grants(&region, req.word(2)) || aspace_cap == 0
    {
        return None;
    }
    let reserve = l.growth_floor(pool_total_pages());
    // A fault that opens a superpage window goes to an exclusive hold
    // ([`reserve_superpage`]); a fault on a reserved chunk takes its part of
    // the window's run here, with no split
    // ([`free_pool::Ledger::fault_shared_window`]).
    // SAFETY: this thread holds G shared and the stripe of `rec`, the
    // process the fault's badge names (`stripe_key`), which its turn took
    // before G; `answer.cache` and `answer.slots` are this thread's caches,
    // which no other thread reaches.
    unsafe {
        l.fault_shared_window(
            rec,
            reg,
            va & !(PAGE_SIZE - 1),
            answer.cache,
            &mut answer.slots,
            reserve,
            last_pressure_state(),
            pool_total_pages(),
            &mut answer.runs,
            Superpages::Served,
        )
    }
    .ok()?;
    if let Some(node) = l.record(rec).map(|r| r.budget)
    {
        l.for_each_limit(node, 0, |cap, bits| {
            let _ = syscall::notification_send(cap, bits);
        });
    }
    Some(SharedRun {
        rec,
        reg,
        aspace_cap,
        prot: region.prot,
    })
}

/// Whether the tail of a turn whose fault was served with G held shared has
/// work to do, read under that hold, each step's condition as the step reads
/// it ([`exclusive_turn`]): the pressure state changed, or stands off
/// NORMAL, or the draw room is open with a short draw latched, or a pressure
/// pass runs ([`signal_pressure`]); the retire step has work ([`retire_step`]); an
/// eviction job is done (`evict::turn`, whose clock runs only off NORMAL); the
/// thread's run cache is due a refill ([`refill_due`]); or its slot cache
/// holds fewer than [`SLOT_CACHE_MARK`] ([`refill_slots`]). Every word read
/// that another shared holder moves is an atomic, so a read races only into a
/// tail run for nothing or one left to the next turn, as a tail step's own
/// read past a released G does.
fn tail_due(l: &MemLedger, answer: &Answer) -> bool
{
    let last = last_pressure_state();
    let now = l.pressure_state(last, pool_total_pages());
    now != last
        || now.level != PressureLevel::Normal
        || (now.draw_open && l.draw_short())
        || l.pressure_due()
        || l.retire_due()
        || evict::jobs_done()
        || refill_due(l, answer.cache, CacheFill::Mark).is_some()
        || answer.slots.len() < SLOT_CACHE_MARK
}

/// End, under an exclusive hold of G, the fault `req` whose window's runs
/// The window of the fault `run`, its runs in [`Answer::runs`], which
/// [`shared_fault`] recorded but did not place, for `failure`. A map
/// that failed is funded and made again as [`back_fault_span`]'s is
/// ([`fund_and_place`]). The runs mapped whole, the faulting chunk's first,
/// are kept and the rest taken back ([`settle_window`]). When not even the
/// faulting chunk's run is mapped (a zero failed, or funding cannot make its
/// map), every run is taken back, and the fault is served again as any is
/// ([`handle_fault`]), which declines it or backs it with a smaller run.
fn place_unplaced(
    held: &mut Held,
    req: &IpcMessage,
    answer: &mut Answer,
    run: SharedRun,
    failure: Placing<i64>,
)
{
    held.set_kind(HoldKind::FaultTake);
    let runs = answer.runs;
    let frames = runs.frames();
    let Some(&frame) = frames.first()
    else
    {
        handle_fault(held, req, answer);
        return;
    };
    let end = frame
        .va
        .saturating_add(u64::from(frame.page_count).saturating_mul(PAGE_SIZE));
    // The run is recorded and charged: the map's funding admits no pending
    // pages beside it, and holds no slot for its record.
    let target = FaultTarget {
        rec: run.rec,
        aspace_cap: run.aspace_cap,
        prot: run.prot,
        span: (frame.va, end),
        page_base: req.word(1) & !(PAGE_SIZE - 1),
        held: 0,
        committed: None,
        charged: true,
        cache: answer.cache,
        home: None,
        further: Further::NONE,
        superpage: None,
        reserved: None,
    };
    let all = window_jobs(frames, run.prot);
    let jobs = all.get(..frames.len()).unwrap_or(&[]);
    let mapped = match failure
    {
        Placing::Map(from, e) => match fund_and_place(held, &target, jobs, 0, from, e)
        {
            Ok(()) => frames.len(),
            Err((index, _)) => job_of(jobs, index),
        },
        Placing::Prepare(_) => 0,
    };
    settle_window(held, &target, run.reg, frames, mapped);
    if mapped > 0
    {
        held.set_kind(HoldKind::FaultEnd);
        answer.set_status(syscall_abi::FAULT_REPLY_RESUME);
        return;
    }
    handle_fault(held, req, answer);
}

/// The fault on `page_base` of the region `reg` (`region`) of the process
/// `rec`, whose delegated address space is `aspace_cap`, and the pages of
/// its span: the part of the page's chunk around it that no earlier run
/// backs, read from the chunk's entry in the region's chunk table, once the
/// arena slots recording a run there takes (its descriptor, and the chunk's
/// path in the table) are secured: those `slots`, the faulting thread's
/// slot cache, holds, which the record draws first
/// (`free_pool::Ledger::back_chunk_pinned`), and the rest free in the arena.
/// `None` when the page itself is backed.
/// Shared by a fault ([`handle_fault`]) and `MAKE_RESIDENT`'s read of an
/// attachment ([`resident_origin`]).
///
/// # Errors
/// `FaultDecline::NoArenaSlot` when the slots cannot be secured.
fn fault_target(
    l: &mut MemLedger,
    rec: NodeIdx,
    reg: NodeIdx,
    region: &DemandRegion,
    page_base: u64,
    aspace_cap: u64,
    slots: &SlotCache,
) -> Result<Option<(FaultTarget, u32)>, (FaultDecline, u64)>
{
    let (chunk_base, chunk_pages) = chunk_for(region, page_base);
    let entry = l.chunk_at(reg, page_base);
    // The page lies in its chunk, below `DEMAND_CHUNK_PAGES`.
    let page = u32::try_from(page_base.saturating_sub(chunk_base) / PAGE_SIZE).unwrap_or(0);
    let Some((first, end)) = entry.unbacked_span(page, chunk_pages)
    else
    {
        return Ok(None);
    };
    let span_start = chunk_base.saturating_add(u64::from(first).saturating_mul(PAGE_SIZE));
    let span_end = chunk_base.saturating_add(u64::from(end).saturating_mul(PAGE_SIZE));
    // The slots the thread's cache holds count toward the record's.
    let need = l.back_slots_beyond(reg, page_base, slots);
    let committed = l.is_committed(reg).then_some(reg);
    if !ensure_committed_slots(l, need, committed)
    {
        return Err((FaultDecline::NoArenaSlot, 0));
    }
    let target = FaultTarget {
        rec,
        aspace_cap,
        prot: region.prot,
        span: (span_start, span_end),
        page_base,
        held: need,
        committed,
        charged: false,
        cache: NODE_NULL,
        home: None,
        further: Further::NONE,
        superpage: None,
        reserved: Some(entry.reserved().is_some()),
    };
    // The span lies in the chunk, so its page count is at most
    // `DEMAND_CHUNK_PAGES`, and at least 1, the page.
    Ok(Some((target, end.saturating_sub(first))))
}

/// Map the origin of the attachment `att`, the region `reg` (`region`) of
/// the process `rec`, over the span around the page of `va` that no copy
/// backs, as a read fault there does ([`fault_target`], [`map_origin`]), for
/// `MAKE_RESIDENT`. Returns where the walk goes on, past what it mapped or
/// past the page when the page has a copy of its own, and whether it mapped.
///
/// # Errors
/// The [`FaultDecline`] and its detail word.
fn resident_origin(
    l: &mut MemLedger,
    rec: NodeIdx,
    reg: NodeIdx,
    region: &DemandRegion,
    att: Attachment,
    va: u64,
    aspace_cap: u64,
) -> Result<(u64, bool), (FaultDecline, u64)>
{
    let page_base = va & !(PAGE_SIZE - 1);
    let past = page_base.saturating_add(PAGE_SIZE);
    let Some((target, _)) = fault_target(
        l,
        rec,
        reg,
        region,
        page_base,
        aspace_cap,
        &SlotCache::EMPTY,
    )?
    else
    {
        return Ok((past, false));
    };
    let mapped_end = map_origin(l, &target, region, att)?;
    Ok((mapped_end.max(past), true))
}

/// The demand fault [`back_fault_span`] backs.
#[derive(Clone, Copy)]
struct FaultTarget
{
    /// The faulting process's record.
    rec: NodeIdx,
    /// Its delegated address space.
    aspace_cap: u64,
    /// The region's protection.
    prot: u64,
    /// The part of the chunk no earlier run backs, `[start, end)`.
    span: (u64, u64),
    /// The faulting page.
    page_base: u64,
    /// The arena slots recording the run takes beyond those the faulting
    /// thread's slot cache held when the fault was found, kept free through a
    /// page-table top-up.
    held: u64,
    /// The region's slot when it is committed: its commitment carries the
    /// run's charge, its page-table reservation the donations the map needs,
    /// and its metadata bound the arena's growth for the fault
    /// (services/memmgr/docs/memory-pool.md § Commit).
    committed: Option<NodeIdx>,
    /// The run's pages are charged already: a chunk's own runs mapped back
    /// after an eviction is cancelled, or a restore's
    /// (services/memmgr/docs/memory-pool.md § Eviction).
    charged: bool,
    /// The faulting thread's cache of free demand-chunk runs, which a run of
    /// a whole chunk comes from first ([`select_fault_pages`]); [`NODE_NULL`]
    /// for none.
    cache: NodeIdx,
    /// The node class of the thread that receives the fault, in whose node
    /// order a run its cache cannot give is taken (`free_pool::NodeOrder::home`,
    /// [`home_order`], [`select_at`]); `None` for a node-blind selection.
    home: Option<u16>,
    /// The chunks of the fault's window past the faulting page's
    /// ([`window_target`]), which [`back_fault_span`] backs beside it.
    further: Further,
    /// The region of a demand fault the superpage windows serve
    /// (services/memmgr/docs/memory-pool.md § Superpage windows): a whole
    /// chunk's run is its part of its window's run, or opens its window
    /// ([`reserve_superpage`]), and a part of a reserved chunk releases its
    /// window first ([`select_fault_pages`]). `None` for every other run a
    /// fault target backs.
    superpage: Option<NodeIdx>,
    /// Whether the faulting chunk is reserved, as its entry said when
    /// [`fault_target`] read it, in the hold of G the target's first run is
    /// selected in: [`back_fault_span`] passes it to that selection only
    /// ([`select_fault_pages`]), which so walks the region's chunk table no
    /// second time ([`free_pool::Ledger::reserved_as_read`]), and a retry
    /// after an undo, which released G and may have given the chunk back to
    /// its window, reads the table. `None` when no entry was read.
    reserved: Option<bool>,
}

/// The chunks past the faulting one that a demand fault's window backs, by
/// base, nearest first ([`free_pool::window::FaultSpan::further`]).
#[derive(Clone, Copy)]
struct Further
{
    bases: [u64; WINDOW_CHUNKS],
    count: usize,
}

impl Further
{
    /// No further chunk: the fault backs its own chunk's span alone.
    const NONE: Self = Self {
        bases: [0; WINDOW_CHUNKS],
        count: 0,
    };

    /// Add the chunk at `base`; nothing once the window holds
    /// [`WINDOW_CHUNKS`] chunks.
    fn push(&mut self, base: u64)
    {
        if let Some(at) = self.bases.get_mut(self.count)
        {
            *at = base;
            self.count = self.count.saturating_add(1);
        }
    }

    /// The chunks' bases, nearest first.
    fn bases(&self) -> &[u64]
    {
        self.bases.get(..self.count).unwrap_or(&[])
    }
}

/// Fit `target`, a fault in the region `reg` (`region`) that no attachment
/// maps, to the fault's window ([`free_pool::Ledger::demand_window`];
/// services/memmgr/docs/memory-pool.md § Demand faults): narrow its span to
/// the window's part in the faulting page's chunk, name the window's further
/// chunks, and write the region's isolation score the window leaves. Returns
/// the span's pages; `None`, the target as it was, when the page is backed,
/// or when its part in the chunk would not lie in the span, which the window's
/// contract excludes.
fn window_target(
    l: &mut MemLedger,
    reg: NodeIdx,
    region: &DemandRegion,
    target: &mut FaultTarget,
) -> Option<u32>
{
    let window = l.demand_window(reg, target.page_base)?;
    l.set_fault_score(reg, window.score);
    let page = target.page_base.saturating_sub(region.va_base) / PAGE_SIZE;
    let va = |p: u64| region.va_base.saturating_add(p.saturating_mul(PAGE_SIZE));
    let (first, end) = window.in_chunk(page);
    let span = (va(first), va(end));
    // The window holds no backed page and the faulting one, so its part in
    // the chunk lies in the span the chunk's entry gave; one that did not
    // would leave the span as it was.
    if span.0 < target.span.0
        || span.1 > target.span.1
        || target.page_base < span.0
        || target.page_base >= span.1
    {
        return None;
    }
    target.span = span;
    for index in window.further(page)
    {
        target
            .further
            .push(va(index.saturating_mul(u64::from(DEMAND_CHUNK_PAGES))));
    }
    // The part lies in the chunk, so it fits a `u32`.
    u32::try_from(end.saturating_sub(first)).ok()
}

/// Back the span of `target` in the region `reg` with one run of at most
/// `span_pages` pages around the faulting page, written by `fill` and mapped
/// into the process, and each of its window's further chunks that a run is
/// taken for ([`take_further`]) with a zeroed run of its own, with G held only
/// for the bookkeeping (services/memmgr/docs/memory-pool.md § Demand faults):
/// under G the run is selected, as much of the span as the budget admits
/// ([`select_fault_run`]), and recorded on its chunk, charged and pinned
/// ([`take_fault_run`]), as is each further chunk's; with G released each is
/// written, `unmap` first unmapping what the process maps where the
/// faulting chunk's run goes, and then mapped; under G again, in the turn's
/// tail section, the chunks of the runs mapped are unpinned, and a run that
/// was not mapped is taken back ([`settle_window`]). A further chunk whose
/// zero or map fails ends the window there. When the map needs page-table
/// funding the budget or the reserve refuses beside a run of more than one
/// page, a run smaller by
/// the least donation backs the fault instead, so the fault is declined only
/// when not even the faulting page and the least donation fit. The faulting
/// process's stripe is held throughout, so no request acting for it runs
/// between the sections.
///
/// # Errors
/// The [`FaultDecline`] and its detail word ([`decline_fault`]).
fn back_fault_span(
    held: &mut Held,
    target: &FaultTarget,
    reg: NodeIdx,
    span_pages: u32,
    fill: Fill,
    mut unmap: Option<(u64, u64)>,
    slots: &mut SlotCache,
) -> Result<(), (FaultDecline, u64)>
{
    let mut cap = span_pages;
    let mut further = target.further;
    let mut reserved = target.reserved;
    loop
    {
        let frame = take_fault_run(held, target, reg, cap, reserved, slots)?;
        let runs = take_further(held, target, reg, frame, further, slots);
        // A retry backs less than its span, and takes no further chunk. It
        // reads its chunk's entry again: G is released before it, and the
        // undo may have given the chunk back to its window.
        further = Further::NONE;
        reserved = None;
        // The runs are recorded and charged: the maps' funding admits no
        // pending pages beside them, and holds no slot for their records.
        let placed = FaultTarget {
            held: 0,
            charged: true,
            further: Further::NONE,
            ..*target
        };
        let aspace_cap = target.aspace_cap;
        let before = unmap.take();
        let all = window_jobs(runs.frames(), target.prot);
        // The closure reads the runs and their maps where they lie.
        let (runs_at, all_at) = (&runs, &all);
        let placing = release_for(held, move || {
            if let Err(e) = fill_run(fill, &frame, before, aspace_cap)
            {
                return (0, Err(Placing::Prepare(e)));
            }
            // A further chunk's run whose zero fails ends the window there,
            // its run and those after it mapped nowhere.
            let zeroed = runs_at
                .frames()
                .iter()
                .skip(1)
                .take_while(|f| zero_frame(f).is_ok())
                .count()
                .saturating_add(1);
            let jobs = all_at.get(..zeroed).unwrap_or(&[]);
            let mapped = run_map_jobs(aspace_cap, jobs, 0);
            (zeroed, mapped.map_err(|(index, e)| Placing::Map(index, e)))
        });
        let (zeroed, placing) = placing;
        let jobs = all.get(..zeroed).unwrap_or(&[]);
        let mapped = match placing
        {
            Ok(()) => Ok(zeroed),
            Err(Placing::Prepare(e)) => Err(MapRefusal::Map(e)),
            Err(Placing::Map(from, e)) => match fund_and_place(held, &placed, jobs, 0, from, e)
            {
                Ok(()) => Ok(zeroed),
                Err((index, refusal)) => match job_of(jobs, index)
                {
                    0 => Err(refusal),
                    whole => Ok(whole),
                },
            },
        };
        let refusal = match mapped
        {
            Ok(whole) =>
            {
                settle_window(held, target, reg, runs.frames(), whole);
                return Ok(());
            }
            Err(refusal) => refusal,
        };
        settle_window(held, target, reg, runs.frames(), 0);
        match refusal
        {
            MapRefusal::Limit | MapRefusal::Reserve(_) if frame.page_count > 1 =>
            {
                cap = frame
                    .page_count
                    .saturating_sub(CLIENT_TOPUP_MIN_PAGES)
                    .max(1);
            }
            MapRefusal::Limit => return Err((FaultDecline::BudgetLimit, 0)),
            MapRefusal::Map(e) | MapRefusal::Reserve(e) =>
            {
                return Err((FaultDecline::MapFailed, e.unsigned_abs()));
            }
        }
    }
}

/// Write the fault's run `frame` before the process can read it
/// (services/memmgr/docs/memory-pool.md § Frame contents), as `fill` says,
/// then unmap `before`, the pages the process maps where the run goes, from
/// its address space `aspace_cap`. Runs with G released.
fn fill_run(
    fill: Fill,
    frame: &FrameDesc,
    before: Option<(u64, u64)>,
    aspace_cap: u64,
) -> Result<(), i64>
{
    let (cap_slot, offset) = (frame.cap_slot, frame.cap_offset());
    match fill
    {
        Fill::Zero => zero_frame(frame)?,
        Fill::Copy { cap, page } =>
        {
            // SAFETY: `cap_slot` is a run just taken from the free pool, a
            // cache or a superpage window's run, which memmgr maps nowhere in
            // its own address space, so the copy changes no memory memmgr
            // reads; `offset` is the run's first page in it. `cap` is
            // memmgr's cap on a frame of the object the attachment holds and
            // `page` a page of it ([`copy_object_page`]): the frame stays the
            // object's until the object retires, which no attached object does
            // while the faulting process's stripe is held, so the copy reads
            // none of another owner's.
            unsafe { syscall::memory_copy(cap_slot, offset, 1, cap, page) }?;
        }
    }
    if let Some((va, n)) = before
    {
        // The unmap invalidates each leaf on every CPU before it returns, so
        // no thread of the process reads the old page through a stale entry
        // where the run is then mapped writable.
        // SAFETY: `aspace_cap` is a client address space procmgr delegated
        // (`DELEGATE_ASPACE`), never memmgr's own, so the unmap changes
        // nothing memmgr runs on.
        unsafe { syscall::mem_unmap(aspace_cap, va, n) }?;
    }
    Ok(())
}

/// The runs of the window of `target`, a fault in the region `reg`: the
/// faulting chunk's `frame`, then a run for each of the chunks of `further`
/// ([`take_window_chunk`]), nearest first, up to the first not taken. A
/// further chunk is a prefetch, taken only while the pressure level is
/// NORMAL ([`free_pool::Ledger::window_extends`]) and when `frame` backs the
/// whole span of `target` (services/memmgr/docs/memory-pool.md § Demand
/// faults).
fn take_further(
    l: &mut MemLedger,
    target: &FaultTarget,
    reg: NodeIdx,
    frame: FrameDesc,
    further: Further,
    slots: &mut SlotCache,
) -> WindowRuns
{
    let mut runs = WindowRuns::one(frame);
    let end = frame
        .va
        .saturating_add(u64::from(frame.page_count).saturating_mul(PAGE_SIZE));
    if further.bases().is_empty()
        || (frame.va, end) != target.span
        || !l.window_extends(last_pressure_state(), pool_total_pages())
    {
        return runs;
    }
    for &base in further.bases()
    {
        if runs.is_full()
        {
            break;
        }
        let Some(frame) = take_window_chunk(l, target, reg, base, slots)
        else
        {
            break;
        };
        runs.push(frame);
    }
    runs
}

/// A run recorded on the chunk at `base` of the region `reg`, a further chunk
/// of the window of `target`, charged and pinned
/// ([`free_pool::Ledger::back_chunk_pinned`]); `None`, nothing changed, when
/// the chunk is not unbacked with no backed page, or its charge is not
/// admitted whole without a recheck, a limit event or an eviction (a committed
/// region's draw room above its floor, [`evict::draw_floor`]; else
/// [`free_pool::Ledger::admissible`]), or no run of the faulting thread's
/// cache or one contiguous free run covers it, or its record's slots cannot
/// be secured.
fn take_window_chunk(
    l: &mut MemLedger,
    target: &FaultTarget,
    reg: NodeIdx,
    base: u64,
    slots: &mut SlotCache,
) -> Option<FrameDesc>
{
    let region = l.region(reg)?;
    let (chunk_base, pages) = chunk_for(&region, base);
    let entry = l.chunk_at(reg, base);
    if chunk_base != base
        || !matches!(entry.state(), ChunkState::Unbacked | ChunkState::Reserved)
        || entry.backed() != 0
        || entry.pinned()
    {
        return None;
    }
    let want = u64::from(pages);
    let admitted = if target.committed.is_some()
    {
        let floor = evict::draw_floor(l, target.rec);
        l.draw_room(floor) >= want
    }
    else
    {
        let reserve = l.growth_floor(pool_total_pages());
        l.admissible(target.rec, want, reserve) == Ok(want)
    };
    if !admitted
    {
        return None;
    }
    // A reserved chunk is backed by its part of its window's run, and a
    // chunk of a window the stream reaches opens that window when it may
    // (services/memmgr/docs/memory-pool.md § Superpage windows).
    let whole = pages == DEMAND_CHUNK_PAGES;
    let windowed = if !whole || target.superpage.is_none()
    {
        None
    }
    else if entry.state() == ChunkState::Reserved
    {
        Some(l.take_reserved_chunk(reg, base)?)
    }
    else
    {
        reserve_superpage(l, target, reg, base)
    };
    let picked = if let Some(frame) = windowed
    {
        frame
    }
    else if let Some(run) = whole
        .then(|| l.pool.cache_pop(&mut l.arena, target.cache))
        .flatten()
    {
        run_frame(run, pages)
    }
    else
    {
        let frame = grant_frame(&select_at(l, pages, Fit::Contiguous, target.home).ok()?);
        if frame.page_count != pages
        {
            give_back_run(l, reg, &frame);
            return None;
        }
        frame
    };
    let frame = FrameDesc { va: base, ..picked };
    let need = l.back_slots_beyond(reg, base, slots);
    if !ensure_committed_slots(l, need, target.committed)
        || l.back_chunk_pinned(target.rec, reg, frame, slots).is_err()
    {
        give_back_run(l, reg, &frame);
        return None;
    }
    Some(frame)
}

/// The map of each of the window's runs `frames` with the protection `prot`,
/// in the order of the runs; the array's entries past them map nothing.
fn window_jobs(frames: &[FrameDesc], prot: u64) -> [MapJob; WINDOW_CHUNKS]
{
    let none = MapJob {
        cap: 0,
        va: 0,
        offset: 0,
        pages: 0,
        step: 0,
        prot,
    };
    let mut jobs = [none; WINDOW_CHUNKS];
    for (job, frame) in jobs.iter_mut().zip(frames)
    {
        *job = MapJob::of(frame, 0, prot);
    }
    jobs
}

/// The index in `jobs` of the job that holds the map of index `index`
/// counted across them ([`run_map_jobs`]): the jobs before it are mapped
/// whole when that map fails.
fn job_of(jobs: &[MapJob], index: usize) -> usize
{
    let mut base: usize = 0;
    for (i, job) in jobs.iter().enumerate()
    {
        base = base.saturating_add(map_count(job));
        if index < base
        {
            return i;
        }
    }
    jobs.len().saturating_sub(1)
}

/// End the runs `frames` of the window of `target` in the region `reg` under
/// G, the faulting chunk's first: the chunks of the first `mapped`, each
/// mapped whole, are unpinned, and each run after them is taken back
/// ([`undo_fault_run`]).
fn settle_window(
    held: &mut Held,
    target: &FaultTarget,
    reg: NodeIdx,
    frames: &[FrameDesc],
    mapped: usize,
)
{
    for (i, &frame) in frames.iter().enumerate()
    {
        if i < mapped
        {
            held.unpin_chunk(target.rec, reg, frame.va);
        }
        else
        {
            undo_fault_run(held, target, reg, frame);
        }
    }
}

/// What a fault's run holds before it is mapped ([`back_fault_span`]).
#[derive(Clone, Copy)]
enum Fill
{
    /// Zeroes, which the kernel writes (`SYS_MEMORY_ZERO`, [`zero_run`]).
    Zero,
    /// A copy of the page `page` of the object frame memmgr's cap `cap`
    /// names, which the kernel copies (`SYS_MEMORY_COPY`).
    Copy
    {
        /// memmgr's cap on the object frame.
        cap: u64,
        /// The page of the frame.
        page: u64,
    },
}

/// Section A of a fault that backs a run ([`back_fault_span`]), under G:
/// select the run of at most `cap` pages ([`select_fault_run`], `reserved`
/// as [`FaultTarget::reserved`] says, or `None` for a retry), place it in
/// its chunk ([`fault_window`]), and record it on the chunk of the region
/// `reg`, charged and pinned ([`free_pool::Ledger::back_chunk_pinned`]), so
/// every page of it is in an account while G is released and no eviction
/// takes the chunk then. A run that cannot be recorded, mapped nowhere yet,
/// returns to the pool, and the fault is declined with
/// [`FaultDecline::FrameRecord`].
///
/// # Errors
/// The [`FaultDecline`] and its detail word ([`decline_fault`]).
fn take_fault_run(
    l: &mut MemLedger,
    target: &FaultTarget,
    reg: NodeIdx,
    cap: u32,
    reserved: Option<bool>,
    slots: &mut SlotCache,
) -> Result<FrameDesc, (FaultDecline, u64)>
{
    let picked = select_fault_run(l, target, cap, reserved).map_err(|reason| (reason, 0))?;
    // The run's mapped VA, which places it in its chunk.
    let frame = FrameDesc {
        va: fault_window(
            target.span.0,
            target.span.1,
            target.page_base,
            picked.page_count,
        ),
        ..picked
    };
    // The record's slots beyond those the cache holds now: a retry after an
    // undo finds the chunk's path made, and the cache drawn on by the try
    // before, whose descriptor went to the free list.
    let need = l.back_slots_beyond(reg, target.page_base, slots);
    if !ensure_committed_slots(l, need, target.committed)
        || l.back_chunk_pinned(target.rec, reg, frame, slots).is_err()
    {
        give_back_run(l, reg, &frame);
        return Err((FaultDecline::FrameRecord, 0));
    }
    Ok(frame)
}

/// Take back the run `frame` of a fault that did not map it whole, which
/// [`take_fault_run`] recorded pinned on its chunk of the region `reg`:
/// unmap whatever part of it a failed map left mapped, with G released, then
/// under G undo its record and charge ([`free_pool::Ledger::unback_chunk`])
/// and give it back where it came from ([`give_back_run`]): a chunk's part
/// of its superpage window's run to its window, any other run to the pool.
/// The unmap keeps the page tables, as [`release_unmapped_chunk`]'s does.
/// When the unmap fails, the run may still be mapped, so it is accounted to
/// the record instead, for `PROCESS_DIED` to reclaim, a part of a window's
/// run first moved to a cap of its own
/// ([`free_pool::Ledger::demote_chunk`]); with no slot for that either, it
/// stays owned and counted in `pool_total` but out of circulation. A record
/// the ledger refuses to undo, or whose window refuses the demotion, stays,
/// unpinned, reclaimed with its region as a mapped run is.
fn undo_fault_run(held: &mut Held, target: &FaultTarget, reg: NodeIdx, frame: FrameDesc)
{
    let aspace_cap = target.aspace_cap;
    // SAFETY: `aspace_cap` is a client address space procmgr delegated
    // (`DELEGATE_ASPACE`), never memmgr's own, so the unmap changes nothing
    // memmgr runs on.
    let unmapped = release_for(held, || unsafe {
        syscall::mem_unmap(aspace_cap, frame.va, u64::from(frame.page_count))
    })
    .is_ok();
    let l: &mut MemLedger = held;
    // A run left mapped is accounted on a cap of its own: its window cannot
    // take it back.
    let own = if unmapped || !frame.in_window()
    {
        Some(frame)
    }
    else
    {
        l.demote_chunk(reg, frame.va, Cuts)
    };
    let Some(frame) = own
    else
    {
        l.unpin_chunk(target.rec, reg, frame.va);
        return;
    };
    if l.unback_chunk(target.rec, reg, frame).is_err()
    {
        l.unpin_chunk(target.rec, reg, frame.va);
        return;
    }
    if unmapped
    {
        give_back_run(l, reg, &frame);
    }
    else if ensure_slots(l, 1)
    {
        let _ = l.push_frame(target.rec, frame);
    }
}

/// Back the span of `target` under G, with `content` writing
/// each run selected before it is mapped: `content(l, cap, va, pages)` for
/// the run's Memory cap, the address it will map at and its pages, every
/// page of which it writes. A run is mapped nowhere while `content` runs, so
/// one it refuses returns to the pool as it is. `FILL_REGION` passes a copy
/// of an object's pages ([`object::handle_fill_region`]).
///
/// # Errors
/// The [`FaultDecline`] and its detail word ([`decline_fault`]).
fn back_span_with(
    l: &mut MemLedger,
    target: &FaultTarget,
    span_pages: u32,
    mut content: impl FnMut(&mut MemLedger, u64, u64, u32) -> Result<(), i64>,
) -> Result<FrameDesc, (FaultDecline, u64)>
{
    let mut cap = span_pages;
    loop
    {
        // An attachment's fill serves no superpage window, so the selection
        // learns nothing of its chunk's reservation.
        let picked = select_fault_run(l, target, cap, None).map_err(|reason| (reason, 0))?;
        let pages = picked.page_count;
        // The run's mapped VA, which places it in its chunk. A run of a
        // superpage window is a whole chunk's, which an attachment's fault,
        // the one that writes its content here, never takes
        // ([`reserve_superpage`]), so the run is on a cap of its own.
        let frame = FrameDesc {
            va: fault_window(target.span.0, target.span.1, target.page_base, pages),
            ..picked
        };

        // Write the run before the process can read it. It is mapped nowhere
        // yet, so a failure returns it to the pool as it is.
        if let Err(e) = content(l, frame.cap_slot, frame.va, pages)
        {
            give_back_run(l, NODE_NULL, &frame);
            return Err((FaultDecline::MapFailed, e.unsigned_abs()));
        }

        // Map first; the caller records the run in its chunk after, so a
        // failed map leaves the chunk's entry as it was. A page-table top-up
        // during the map holds the slots recording the run needs.
        let Err(refusal) = map_client_chunk(l, target, &frame)
        else
        {
            return Ok(frame);
        };
        release_unmapped_chunk(l, target.rec, target.aspace_cap, frame);
        match refusal
        {
            MapRefusal::Limit | MapRefusal::Reserve(_) if pages > 1 =>
            {
                cap = pages.saturating_sub(CLIENT_TOPUP_MIN_PAGES).max(1);
            }
            MapRefusal::Limit => return Err((FaultDecline::BudgetLimit, 0)),
            MapRefusal::Map(e) | MapRefusal::Reserve(e) =>
            {
                return Err((FaultDecline::MapFailed, e.unsigned_abs()));
            }
        }
    }
}

/// Why [`map_client_chunk`] did not map a demand chunk.
enum MapRefusal
{
    /// The last map failed with this error.
    Map(i64),
    /// Funding the page tables the map needs would take the subtree of the
    /// process's budget node, or of an ancestor, over its max.
    Limit,
    /// Funding the page tables the map needs would take the growth floor from a
    /// budget node outside the system reserve; the last map failed with this
    /// error.
    Reserve(i64),
}

impl MapRefusal
{
    /// The [`FaultDecline`] and detail word a fault that cannot map its run
    /// declines with ([`decline_fault`]).
    const fn decline(&self) -> (FaultDecline, u64)
    {
        match *self
        {
            Self::Limit => (FaultDecline::BudgetLimit, 0),
            Self::Map(e) | Self::Reserve(e) => (FaultDecline::MapFailed, e.unsigned_abs()),
        }
    }
}

/// Why [`fund_client_page_tables`] funded nothing.
enum FundRefusal
{
    /// The process's budget admits not even the smallest donation.
    Limit,
    /// Not even the smallest donation fits above the growth floor, and the
    /// process's budget node is outside the system reserve.
    Reserve,
    /// Any other failure, which leaves the map's own error standing.
    Failed,
}

/// Map the demand chunk `frame` describes into the client address space of
/// `target` at `frame.va` with the region's protection. When the kernel
/// reports the client's page-table pool exhausted, memmgr funds the pool from
/// its own ([`fund_client_page_tables`]), holding the `target.held` arena
/// slots that recording the chunk takes, and maps again, at most
/// [`PT_FUND_ROUNDS`] times for each leaf-table window of the chunk
/// (`free_pool::leaf_windows`). Returns the last map error otherwise, [`MapRefusal::Limit`] when
/// the process's budget refused the funding, or [`MapRefusal::Reserve`] when
/// the growth floor did.
///
/// Pool outers are full-rights, so `mem_map` gates the mapping to `prot`
/// directly (the kernel grants read at every map, and W^X is enforced); no
/// per-fault inner derivation is needed. The kernel holds the mapping
/// independently of the cap, which stays in memmgr as the reclaim anchor. A
/// failed map can leave the chunk's first pages mapped, those of the windows
/// before the failing one included; a repeat maps them again in place.
fn map_client_chunk(
    l: &mut MemLedger,
    target: &FaultTarget,
    frame: &FrameDesc,
) -> Result<(), MapRefusal>
{
    map_client(l, target, frame, 0, target.prot)
}

/// Map pages `[offset, offset + frame.page_count)` of the Memory cap
/// `frame.cap_slot` into the client address space of `target` at `frame.va`
/// with the protection `prot`, funding its page tables as
/// [`map_client_chunk`] describes.
fn map_client(
    l: &mut MemLedger,
    target: &FaultTarget,
    frame: &FrameDesc,
    offset: u64,
    prot: u64,
) -> Result<(), MapRefusal>
{
    let job = MapJob::of(frame, offset, prot);
    map_job_locked(
        l,
        target,
        &job,
        map_pending(target, u64::from(frame.page_count)),
    )
}

/// The pages a map's page-table funding admits beside its donation
/// ([`fund_client_page_tables`]): `pages`, those of the run being mapped,
/// unless a committed region's commitment carries their charge already, or
/// they are charged already (a chunk's own runs mapped back, a restore's, or a
/// fault's run recorded before its map).
const fn map_pending(target: &FaultTarget, pages: u64) -> u64
{
    if target.committed.is_some() || target.charged
    {
        0
    }
    else
    {
        pages
    }
}

/// Maps of one Memory cap into a client address space: `pages` pages from
/// `va`, in steps of `step` pages, each mapping the cap from its page
/// `offset` with the protection `prot` (a run's whole span in one step, or
/// a zero frame's one page at each page of a span). Each step is mapped one
/// leaf-table window at a time (`free_pool::leaf_windows`), so a map the
/// client's page-table pool cannot fund fails at one window, which is mapped
/// again once the pool is funded.
#[derive(Clone, Copy)]
struct MapJob
{
    cap: u64,
    va: u64,
    offset: u64,
    pages: u64,
    step: u64,
    prot: u64,
}

impl MapJob
{
    /// The maps of the run `frame` describes at `frame.va`, from its page
    /// `offset`, in one step: a page of its cap past the run's own offset in
    /// it ([`FrameDesc::cap_offset`]).
    fn of(frame: &FrameDesc, offset: u64, prot: u64) -> Self
    {
        Self {
            cap: frame.cap_slot,
            va: frame.va,
            offset: frame.cap_offset().saturating_add(offset),
            pages: u64::from(frame.page_count),
            step: u64::from(frame.page_count),
            prot,
        }
    }
}

/// Make the maps of `job` into the client address space `aspace_cap`, one
/// `mem_map` per leaf-table window of each step, from the `from`th on; the
/// ones before it are made already. Needs no G: it reads nothing of the
/// ledger. Returns the index of the map that failed and its error.
fn run_map_job(aspace_cap: u64, job: &MapJob, from: usize) -> Result<(), (usize, i64)>
{
    let step = job.step.max(1);
    let mut index: usize = 0;
    let mut done: u64 = 0;
    while done < job.pages
    {
        let pages = step.min(job.pages.saturating_sub(done));
        let base = job.va.saturating_add(done.saturating_mul(PAGE_SIZE));
        for (first, count) in leaf_windows(base, pages)
        {
            if index >= from
            {
                // SAFETY: `aspace_cap` is a client address space procmgr
                // delegated (`DELEGATE_ASPACE`), never memmgr's own, so the
                // map changes nothing memmgr runs on.
                let mapped = unsafe {
                    syscall::mem_map(
                        job.cap,
                        aspace_cap,
                        base.saturating_add(first.saturating_mul(PAGE_SIZE)),
                        job.offset.saturating_add(first),
                        count,
                        job.prot,
                    )
                };
                mapped.map_err(|e| (index, e))?;
            }
            index = index.saturating_add(1);
        }
        done = done.saturating_add(pages);
    }
    Ok(())
}

/// After the map `index` of a job failed with `e`, `rounds` times funded
/// already for that map: whether to fund the client's page-table pool and
/// map again, or the refusal to end with. Funding a map again resets the
/// count when a later map fails ([`PT_FUND_ROUNDS`] per map).
fn fund_or_refuse(
    l: &mut MemLedger,
    target: &FaultTarget,
    pending: u64,
    e: i64,
    rounds: u32,
) -> Result<(), MapRefusal>
{
    if e != SyscallError::OutOfMemory as i64 || rounds == PT_FUND_ROUNDS
    {
        return Err(MapRefusal::Map(e));
    }
    match fund_client_page_tables(l, target, pending)
    {
        Ok(()) => Ok(()),
        Err(FundRefusal::Limit) => Err(MapRefusal::Limit),
        Err(FundRefusal::Reserve) => Err(MapRefusal::Reserve(e)),
        Err(FundRefusal::Failed) => Err(MapRefusal::Map(e)),
    }
}

/// Make the maps of `job` into the client address space of `target` under
/// G, funding the client's page-table pool when the kernel reports it
/// exhausted, as [`map_client_chunk`] describes, beside `pending` pages
/// ([`map_pending`]).
fn map_job_locked(
    l: &mut MemLedger,
    target: &FaultTarget,
    job: &MapJob,
    pending: u64,
) -> Result<(), MapRefusal>
{
    let (mut from, mut rounds) = (0, 0u32);
    loop
    {
        let Err((index, e)) = run_map_job(target.aspace_cap, job, from)
        else
        {
            return Ok(());
        };
        if index != from
        {
            (from, rounds) = (index, 0);
        }
        fund_or_refuse(l, target, pending, e, rounds)?;
        rounds = rounds.saturating_add(1);
    }
}

/// Make the maps of each of `jobs` in turn, as [`run_map_job`] makes one,
/// from the `from`th map counted across them; the ones before it are made
/// already. Needs no G. Returns the index across them of the map that failed
/// and its error.
fn run_map_jobs(aspace_cap: u64, jobs: &[MapJob], from: usize) -> Result<(), (usize, i64)>
{
    let mut base: usize = 0;
    for (i, job) in jobs.iter().enumerate()
    {
        // A job's map count serves only to pass over its maps made already
        // and to index the jobs after it: a demand fault's one job, mapped
        // from its first map, counts none.
        let maps = if i.saturating_add(1) == jobs.len() && from <= base
        {
            usize::MAX
        }
        else
        {
            map_count(job)
        };
        if from < base.saturating_add(maps)
        {
            run_map_job(aspace_cap, job, from.saturating_sub(base))
                .map_err(|(index, e)| (base.saturating_add(index), e))?;
        }
        base = base.saturating_add(maps);
    }
    Ok(())
}

/// The maps [`run_map_job`] makes for `job`: one per leaf-table window of
/// each step.
fn map_count(job: &MapJob) -> usize
{
    let step = job.step.max(1);
    let mut maps: usize = 0;
    let mut done: u64 = 0;
    while done < job.pages
    {
        let pages = step.min(job.pages.saturating_sub(done));
        let base = job.va.saturating_add(done.saturating_mul(PAGE_SIZE));
        maps = maps.saturating_add(leaf_windows(base, pages).count());
        done = done.saturating_add(pages);
    }
    maps
}

/// Where [`place_jobs_released`]'s section with G released stopped.
#[derive(Clone, Copy)]
enum Placing<E>
{
    /// The `prepare` step failed with this error.
    Prepare(E),
    /// The map of this index failed with this error.
    Map(usize, i64),
}

/// Why [`place_jobs_released`] placed nothing.
pub(crate) enum Placed<E>
{
    /// The `prepare` step failed with this error; nothing was mapped.
    Prepare(E),
    /// A map failed as [`map_client_chunk`]'s does; the maps before it may
    /// stand.
    Map(MapRefusal),
}

/// Run `prepare` and make the maps of `job` into the client address space
/// of `target` with G released ([`place_jobs_released`]). A failed
/// `prepare` maps nothing and ends with [`MapRefusal::Map`].
///
/// # Errors
/// As [`map_client_chunk`]'s.
fn place_released(
    held: &mut Held,
    target: &FaultTarget,
    job: &MapJob,
    pending: u64,
    prepare: impl FnOnce() -> Result<(), i64>,
) -> Result<(), MapRefusal>
{
    place_jobs_released(held, target, core::slice::from_ref(job), pending, prepare).map_err(
        |placed| match placed
        {
            Placed::Prepare(e) => MapRefusal::Map(e),
            Placed::Map(refusal) => refusal,
        },
    )
}

/// Run `prepare` and make the maps of each of `jobs` into the client
/// address space of `target` with G released, as [`map_job_locked`] does
/// under G: a map the client's page-table pool cannot fund takes G for the
/// funding alone ([`fund_client_page_tables`], beside `pending` pages) and
/// releases it to map again. G is held on return.
///
/// # Errors
/// [`Placed::Prepare`] with `prepare`'s error, nothing then mapped, and
/// [`Placed::Map`] as [`map_client_chunk`]'s.
pub(crate) fn place_jobs_released<E>(
    held: &mut Held,
    target: &FaultTarget,
    jobs: &[MapJob],
    pending: u64,
    prepare: impl FnOnce() -> Result<(), E>,
) -> Result<(), Placed<E>>
{
    let aspace_cap = target.aspace_cap;
    let placing = release_for(held, || {
        prepare().map_err(Placing::Prepare)?;
        run_map_jobs(aspace_cap, jobs, 0).map_err(|(index, e)| Placing::Map(index, e))
    });
    match placing
    {
        Ok(()) => Ok(()),
        Err(Placing::Prepare(e)) => Err(Placed::Prepare(e)),
        Err(Placing::Map(index, e)) => fund_and_place(held, target, jobs, pending, index, e)
            .map_err(|(_, refusal)| Placed::Map(refusal)),
    }
}

/// Go on with the maps of `jobs` into the client address space of `target`
/// after the map of index `from` across them failed with `e`, made with G
/// released: under G, fund the client's page-table pool beside `pending`
/// pages or refuse ([`fund_or_refuse`]), and with G released map again from
/// the map that failed. G is held on return.
///
/// # Errors
/// The index across `jobs` of the map that failed last, the maps before it
/// made, and the refusal, as [`map_client_chunk`]'s.
fn fund_and_place(
    held: &mut Held,
    target: &FaultTarget,
    jobs: &[MapJob],
    pending: u64,
    mut from: usize,
    mut e: i64,
) -> Result<(), (usize, MapRefusal)>
{
    let aspace_cap = target.aspace_cap;
    let mut rounds = 0u32;
    loop
    {
        fund_or_refuse(held, target, pending, e, rounds).map_err(|refusal| (from, refusal))?;
        rounds = rounds.saturating_add(1);
        let Err((index, failed)) = release_for(held, || run_map_jobs(aspace_cap, jobs, from))
        else
        {
            return Ok(());
        };
        if index != from
        {
            (from, rounds) = (index, 0);
        }
        e = failed;
    }
}

/// Fund the page-table growth pool of the client address space of `target`
/// from memmgr's free pool: donate a contiguous run of [`ASPACE_TOPUP_PAGES`]
/// (or [`CLIENT_TOPUP_MIN_PAGES`] when no such run is free, or the process's
/// budget admits only that) with augment-mode `cap_create_aspace`, and account
/// the run to the client's record like a grant memmgr did not map
/// ([`FRAME_VA_UNMAPPED`], no region id). The donation is admitted beside the
/// `pending` pages of the demand run whose map needs it, which are charged
/// only once the run is recorded, and is charged to the budget node, so only
/// `PROCESS_DIED` reclaims it, once the address space's teardown has released
/// the donation (services/memmgr/docs/memory-pool.md § Client page-table
/// funding). For a fault in a committed region, the donation is drawn from the
/// region's page-table reservation instead of admitted, two pages at a time
/// (`free_pool::PT_DONATION_PAGES`, which the reservation is sized for;
/// `free_pool::Ledger::draw_pt_reserve`; § Commit), so it is charged once and
/// never refused for budget or RAM. One the reservation no longer holds is
/// admitted as any other.
/// memmgr keeps the run's cap as the reclaim anchor. A refused donation
/// returns the run to the pool. The arena keeps `target.held` free slots
/// beside the run's descriptor, for the caller's demand chunk.
///
/// # Errors
/// [`FundRefusal::Limit`] when the budget admits not even
/// [`CLIENT_TOPUP_MIN_PAGES`]; [`FundRefusal::Reserve`] when they would take
/// the growth floor; [`FundRefusal::Failed`] for every other failure: the
/// arena, the pool or the donation fails.
fn fund_client_page_tables(
    l: &mut MemLedger,
    target: &FaultTarget,
    pending: u64,
) -> Result<(), FundRefusal>
{
    let (rec, aspace_cap) = (target.rec, target.aspace_cap);
    // One slot for this run's descriptor, and those held for the chunk.
    if !ensure_committed_slots(l, target.held.saturating_add(1), target.committed)
    {
        return Err(FundRefusal::Failed);
    }
    // A committed fault's donation is drawn from its region's reservation, in
    // donations of the size the reservation is computed for. One past it (the
    // process's own mapping took a donation's pages in the middle of a map,
    // or reclaimed page tables in the region's span) is admitted as any other,
    // so the process's budget and the growth floor bound what it takes
    // (services/memmgr/docs/memory-pool.md § Commit).
    let drawn = target
        .committed
        .is_some_and(|reg| l.pt_reserve(reg) >= PT_DONATION_PAGES);
    let first = if drawn
    {
        CLIENT_TOPUP_MIN_PAGES
    }
    else if admit(l, rec, u64::from(ASPACE_TOPUP_PAGES), pending).is_ok()
    {
        ASPACE_TOPUP_PAGES
    }
    else
    {
        match admit(l, rec, u64::from(CLIENT_TOPUP_MIN_PAGES), pending)
        {
            Ok(()) => CLIENT_TOPUP_MIN_PAGES,
            Err(ChargeError::Limit) => return Err(FundRefusal::Limit),
            Err(ChargeError::Reserve) => return Err(FundRefusal::Reserve),
        }
    };
    let Ok(grant) = select(l, first, Fit::Contiguous).or_else(|e| {
        if first == CLIENT_TOPUP_MIN_PAGES
        {
            return Err(e);
        }
        select(l, CLIENT_TOPUP_MIN_PAGES, Fit::Contiguous)
    })
    else
    {
        return Err(FundRefusal::Failed);
    };
    let (outer, pages, phys) = grant.entries[0];
    let run = FreeRun {
        cap_slot: outer,
        page_count: u64::from(pages),
        phys_base: phys,
    };
    let frame = FrameDesc {
        cap_slot: outer,
        page_count: pages,
        phys_base: phys,
        va: FRAME_VA_UNMAPPED,
        region_id: NO_REGION_ID,
        charge: NODE_NULL,
        window: OWN_CAP,
    };
    if !l.push_frame(rec, frame)
    {
        insert_run(l, run);
        return Err(FundRefusal::Failed);
    }
    if syscall::cap_create_aspace(outer, aspace_cap, u64::from(pages)).is_ok()
    {
        // A drawn donation was not admitted: draw it from the reservation, so
        // the charge `push_frame` made is the reservation's, not a second one.
        if let Some(reg) = target.committed
            && drawn
        {
            l.draw_pt_reserve(rec, reg, u64::from(pages));
        }
        return Ok(());
    }
    let _ = l.pop_frame(rec);
    insert_run(l, run);
    Err(FundRefusal::Failed)
}

/// Give back a demand chunk whose fault memmgr is declining: unmap whatever
/// part of it a failed map left mapped in the client address space
/// `aspace_cap`, then return it to the free pool. The unmap keeps the page
/// tables, which stay until the region is unregistered: the kernel reclaims a
/// table once it is empty, whatever span emptied it, so a reclaiming unmap here
/// could free a table a neighbouring committed region's page-table reservation
/// funded, and that region's next fault there would draw on it again
/// (services/memmgr/docs/memory-pool.md § Commit). When the unmap fails, the chunk may still be mapped, so it is accounted to
/// the record `rec` instead, for `PROCESS_DIED` to reclaim; with no slot for
/// that either, it stays owned and counted in `pool_total` but out of
/// circulation.
fn release_unmapped_chunk(l: &mut MemLedger, rec: NodeIdx, aspace_cap: u64, frame: FrameDesc)
{
    // SAFETY: `aspace_cap` is a client address space procmgr delegated
    // (`DELEGATE_ASPACE`), never memmgr's own, so the unmap changes nothing
    // memmgr runs on.
    let unmapped = unsafe { syscall::mem_unmap(aspace_cap, frame.va, u64::from(frame.page_count)) };
    if unmapped.is_ok()
    {
        insert_run(
            l,
            FreeRun {
                cap_slot: frame.cap_slot,
                page_count: u64::from(frame.page_count),
                phys_base: frame.phys_base,
            },
        );
    }
    else if ensure_slots(l, 1)
    {
        let _ = l.push_frame(rec, frame);
    }
}

/// Serve the span of `target` in the region `reg`, `access` being the fault's
/// access bits: back it ([`back_fault_span`]), or, in an attachment, map its
/// origin or give a written page a copy of its own ([`attachment_fault`]).
/// Zeroing, copying and every map into the client run with G released; G is
/// held on return, for the turn's tail.
///
/// # Errors
/// The [`FaultDecline`] and its detail word ([`decline_fault`]).
fn serve_span(
    held: &mut Held,
    target: &FaultTarget,
    region: &DemandRegion,
    reg: NodeIdx,
    access: u64,
    span_pages: u32,
    slots: &mut SlotCache,
) -> Result<(), (FaultDecline, u64)>
{
    match held.attachment(reg)
    {
        Some(att) => attachment_fault(held, target, region, reg, att, access, span_pages, slots),
        None => back_fault_span(held, target, reg, span_pages, Fill::Zero, None, slots),
    }
}

/// Serve a fault in the attachment `att`, the region `reg`
/// (services/memmgr/docs/memory-pool.md § Memory objects), `access` being the
/// fault's access bits. A read maps the origin's pages over the span read-only
/// ([`map_origin_released`]) and records nothing. A write, which only a
/// private attachment admits, gives the page a copy of its object page
/// ([`copy_object_page`]), or, for the zero object, backs the span as a
/// committed region's fault does, once the zero-frame leaves in the span are
/// unmapped; either records the run on its chunk ([`back_fault_span`]).
///
/// # Errors
/// The [`FaultDecline`] and its detail word ([`decline_fault`]).
#[expect(
    clippy::too_many_arguments,
    reason = "the fault's hold, target, region and its slot, attachment, access, span and slot cache are each read here"
)]
fn attachment_fault(
    held: &mut Held,
    target: &FaultTarget,
    region: &DemandRegion,
    reg: NodeIdx,
    att: Attachment,
    access: u64,
    span_pages: u32,
    slots: &mut SlotCache,
) -> Result<(), (FaultDecline, u64)>
{
    if access & FAULT_ACCESS_WRITE == 0
    {
        return map_origin_released(held, target, region, att).map(|_| ());
    }
    if held.zero_frame(att.object).is_none()
    {
        return copy_object_page(held, target, region, reg, att, slots);
    }
    // The span's pages map its zero frame or nothing: they are unmapped
    // before the run is mapped writable there.
    let span = (target.span.0, u64::from(span_pages));
    back_fault_span(held, target, reg, span_pages, Fill::Zero, Some(span), slots)
}

/// The maps of the origin of the attachment `att` over the part of the
/// faulting page's chunk no write has copied (`target.span`), through the cap
/// they map (its frame's or its zero frame's, not yet derived), and the rights
/// of the cap derived for them: the pages of it that the object frame holding
/// the faulting page holds, in one step, or the attachment's zero frame at
/// each of its pages for the zero object ([`map_origin`]).
///
/// # Errors
/// [`FaultDecline::NoRegion`] when no frame of the object holds the page.
fn origin_job(
    l: &MemLedger,
    target: &FaultTarget,
    region: &DemandRegion,
    att: Attachment,
) -> Result<(MapJob, u64), (FaultDecline, u64)>
{
    let (start, end) = target.span;
    let (cap, offset, va, pages, step) = if let Some(zero) = l.zero_frame(att.object)
    {
        let pages = end.saturating_sub(start) / PAGE_SIZE;
        (zero.cap_slot, 0, start, pages, 1)
    }
    else
    {
        let page = target.page_base.saturating_sub(region.va_base) / PAGE_SIZE;
        // The attachment lies inside its object, whose frames stay while it is
        // attached, so a frame holds the page.
        let (frame, off) = l
            .object_frame(att.object, att.first_page.saturating_add(page))
            .ok_or((FaultDecline::NoRegion, 0))?;
        // The span's pages before the faulting one that the frame holds, and
        // those from the faulting one on, which count it: `off` is below the
        // frame's page count and the span ends past the faulting page.
        let before = (target.page_base.saturating_sub(start) / PAGE_SIZE).min(off);
        let after = (end.saturating_sub(target.page_base) / PAGE_SIZE)
            .min(u64::from(frame.page_count).saturating_sub(off));
        let pages = before.saturating_add(after);
        let va = target
            .page_base
            .saturating_sub(before.saturating_mul(PAGE_SIZE));
        (frame.cap_slot, off.saturating_sub(before), va, pages, pages)
    };
    // Only an object attachment is executable: `ATTACH_OBJECT` refuses an
    // executable zero-object one. The executable map marks the object's
    // frames as shared text (`MAP_SHARED_TEXT`), so no text write patches a
    // frame that other processes map, or may map later ([`map_origin`]).
    let (rights, prot) = if region.prot & MAP_EXECUTABLE == 0
    {
        (syscall::RIGHTS_MEM_MAP, MAP_READ)
    }
    else
    {
        (
            syscall::RIGHTS_MEM_MAP_RX,
            MAP_READ | MAP_EXECUTABLE | syscall::MAP_SHARED_TEXT,
        )
    };
    let job = MapJob {
        cap,
        va,
        offset,
        pages,
        step,
        prot,
    };
    Ok((job, rights))
}

/// Map the origin of the attachment `att` read-only over the part of the
/// faulting page's chunk no write has copied (`target.span`), under G
/// ([`origin_job`]), for `MAKE_RESIDENT` ([`resident_origin`]). The map
/// goes through a cap derived from memmgr's with the map right alone, deleted
/// after it, and for an executable attachment the execute right too, mapped
/// readable and executable. A leaf records the write and execute rights of the
/// cap it was mapped through as its grant, so no leaf of an attachment's
/// origin carries the write right, and `SYS_MEM_PROTECT` cannot make a page
/// other processes map writable. An executable attachment's leaf carries the
/// execute right, which lets a text write of `SYS_THREAD_WRITE_MEM` patch a
/// read-only page whose frame no other leaf maps, so its map passes
/// `MAP_SHARED_TEXT`: the kernel marks the frame as shared text and refuses
/// the write to it until the frame's last mapping goes, however few
/// processes map it (services/memmgr/docs/memory-pool.md § Memory objects,
/// Faults). A leaf of a non-executable attachment carries neither right, so
/// the kernel refuses the write to it as it is. The kernel keeps the mapping
/// after the cap goes. Returns the end of the pages
/// it mapped.
///
/// # Errors
/// The [`FaultDecline`] and its detail word ([`decline_fault`]).
fn map_origin(
    l: &mut MemLedger,
    target: &FaultTarget,
    region: &DemandRegion,
    att: Attachment,
) -> Result<u64, (FaultDecline, u64)>
{
    let (mut job, rights) = origin_job(l, target, region, att)?;
    let end = job.va.saturating_add(job.pages.saturating_mul(PAGE_SIZE));
    job.cap = syscall::cap_derive(job.cap, rights)
        .map_err(|e| (FaultDecline::MapFailed, e.unsigned_abs()))?;
    let mapped = map_job_locked(l, target, &job, map_pending(target, job.step));
    let _ = syscall::cap_delete(job.cap);
    mapped.map(|()| end).map_err(|r| r.decline())
}

/// Map the origin of the attachment `att` as [`map_origin`] does, for a
/// fault: the maps run with G released ([`place_released`]); the cap they
/// map through is derived and deleted under G. Returns the end of the pages
/// it mapped.
///
/// # Errors
/// The [`FaultDecline`] and its detail word ([`decline_fault`]).
fn map_origin_released(
    held: &mut Held,
    target: &FaultTarget,
    region: &DemandRegion,
    att: Attachment,
) -> Result<u64, (FaultDecline, u64)>
{
    let (mut job, rights) = origin_job(held, target, region, att)?;
    let end = job.va.saturating_add(job.pages.saturating_mul(PAGE_SIZE));
    job.cap = syscall::cap_derive(job.cap, rights)
        .map_err(|e| (FaultDecline::MapFailed, e.unsigned_abs()))?;
    let mapped = place_released(held, target, &job, map_pending(target, job.step), || Ok(()));
    let _ = syscall::cap_delete(job.cap);
    mapped.map(|()| end).map_err(|r| r.decline())
}

/// Give the faulting page of the private attachment `att`, the region `reg`,
/// a copy of its object page, for a write: draw one page from the region's
/// commitment ([`select_fault_run`]) and record it on the page's chunk, then
/// with G released have the kernel copy the object page into it
/// (`SYS_MEMORY_COPY`, one page), unmap the page's read-only leaf from the process,
/// and map the copy with the region's protection ([`back_fault_span`]). The
/// unmap invalidates the leaf on every CPU before it returns, so no thread of
/// the process reads the object page there once the copy is mapped writable
/// (services/memmgr/docs/memory-pool.md § Memory objects).
///
/// # Errors
/// The [`FaultDecline`] and its detail word ([`decline_fault`]).
fn copy_object_page(
    held: &mut Held,
    target: &FaultTarget,
    region: &DemandRegion,
    reg: NodeIdx,
    att: Attachment,
    slots: &mut SlotCache,
) -> Result<(), (FaultDecline, u64)>
{
    let (cap, page) = object_page(held, target, region, att)?;
    back_fault_span(
        held,
        target,
        reg,
        1,
        Fill::Copy { cap, page },
        Some((target.page_base, 1)),
        slots,
    )
}

/// The faulting page's object page, of the object of the attachment `att`:
/// memmgr's cap on the frame that holds it (`FrameDesc::cap_slot`), which
/// stays the object's until the object retires, and the page's index in it.
///
/// # Errors
/// [`FaultDecline::NoRegion`] when no frame of the object holds the page,
/// which an attachment, lying inside its object, never meets.
fn object_page(
    l: &MemLedger,
    target: &FaultTarget,
    region: &DemandRegion,
    att: Attachment,
) -> Result<(u64, u64), (FaultDecline, u64)>
{
    let page = target.page_base.saturating_sub(region.va_base) / PAGE_SIZE;
    let (source, off) = l
        .object_frame(att.object, att.first_page.saturating_add(page))
        .ok_or((FaultDecline::NoRegion, 0))?;
    // `off` is below the frame's page count.
    Ok((source.cap_slot, off))
}

/// Give the page `target.page_base` of the private attachment `att` a page of
/// its own under G, for `MAKE_PRIVATE` ([`make_page_private`]): as a write
/// fault there does ([`attachment_fault`]), a copy of its object page, or
/// zeroes for the zero object, written into one page of the region's
/// commitment, the page's read-only leaf unmapped, and the page mapped with
/// the region's protection ([`back_span_with`]). Returns the run for the
/// caller to record on its chunk.
///
/// # Errors
/// The [`FaultDecline`] and its detail word ([`decline_fault`]).
fn private_copy_locked(
    l: &mut MemLedger,
    target: &FaultTarget,
    region: &DemandRegion,
    att: Attachment,
) -> Result<FrameDesc, (FaultDecline, u64)>
{
    let (aspace_cap, page_base) = (target.aspace_cap, target.page_base);
    let source = if l.zero_frame(att.object).is_some()
    {
        None
    }
    else
    {
        Some(object_page(l, target, region, att)?)
    };
    back_span_with(l, target, 1, |_, cap, _, pages| {
        match source
        {
            Some((src, page)) =>
            {
                // SAFETY: as in [`back_fault_span`]'s copy: `cap` is a run
                // just taken from the free pool, mapped nowhere in memmgr's
                // address space, and `src` memmgr's cap on a frame of the
                // attached object, which stays the object's while G is held.
                unsafe { syscall::memory_copy(cap, 0, 1, src, page) }?;
            }
            None => zero_run(cap, u64::from(pages))?,
        }
        // The unmap invalidates the leaf on every CPU before it returns, so no
        // thread of the process reads the old page once the run is mapped
        // writable there.
        // SAFETY: `aspace_cap` is a client address space procmgr delegated
        // (`DELEGATE_ASPACE`), never memmgr's own, so the unmap changes
        // nothing memmgr runs on.
        unsafe { syscall::mem_unmap(aspace_cap, page_base, 1) }?;
        Ok(())
    })
}

/// Total pages of RAM memmgr owns: every page it has taken ownership of since
/// boot, across all dispositions — bootstrap free runs, in-use bootstrap
/// arenas, and reap donations. memmgr never returns RAM to the kernel, and
/// `memory_split`/`memory_merge` preserve total page count, so this monotonic
/// counter equals the live owned set exactly.
///
/// Ownership — and therefore the count — is taken when memmgr *retains* a cap
/// (a donation that passes validation and is not deleted), independent of
/// whether the run reaches the free pool. A run kept out of circulation
/// because its insert failed is still owned and still counted; counting MUST
/// NOT be gated on pool residency, or the identity under-counts owned RAM.
///
/// This is the `pool_total` of the all-RAM-accounted identity
/// (`system_ram == kernel_reserved + pool_total`). Surfaced in the
/// `DONATE_MEMORY_CAPS` reply (`word(2)`) so callers can read it without a separate
/// IPC. Written and read only under G. The `u64` matches that reply word,
/// and 2^64 pages exceed any physical address space, so the saturating add
/// never clamps.
static POOL_TOTAL_PAGES: AtomicU64 = AtomicU64::new(0);

fn pool_total_pages() -> u64
{
    POOL_TOTAL_PAGES.load(Ordering::Relaxed)
}

fn pool_total_add(pages: u64)
{
    let total = pool_total_pages().saturating_add(pages);
    POOL_TOTAL_PAGES.store(total, Ordering::Relaxed);
}

// ── Memory pressure ──────────────────────────────────────────────────────────

/// The pressure level the last turn read, as its wire value
/// ([`pressure_wire`]), the level memmgr last signalled
/// ([`signal_pressure`]). Written only under an exclusive hold of G, read
/// under either.
static PRESSURE: AtomicU64 = AtomicU64::new(pressure_wire(PressureState::START.level));

/// The pressure level [`signal_pressure`] last computed, at the end of the
/// last turn that ran it.
fn current_pressure() -> PressureLevel
{
    match PRESSURE.load(Ordering::Relaxed)
    {
        memmgr_labels::PRESSURE_LOW => PressureLevel::Low,
        memmgr_labels::PRESSURE_CRITICAL => PressureLevel::Critical,
        _ => PressureLevel::Normal,
    }
}

/// The wire value of `level` (`QUERY_POOL_STATUS` `data[7]`).
const fn pressure_wire(level: PressureLevel) -> u64
{
    match level
    {
        PressureLevel::Normal => memmgr_labels::PRESSURE_NORMAL,
        PressureLevel::Low => memmgr_labels::PRESSURE_LOW,
        PressureLevel::Critical => memmgr_labels::PRESSURE_CRITICAL,
    }
}

/// Whether the draw room the last turn read was open
/// ([`free_pool::Ledger::draw_open`]). Written only under an exclusive hold
/// of G, read under either.
static DRAW_OPEN: AtomicBool = AtomicBool::new(PressureState::START.draw_open);

/// The state the last turn recorded ([`signal_pressure`]): the level and
/// whether the draw room was open.
fn last_pressure_state() -> PressureState
{
    PressureState {
        level: current_pressure(),
        draw_open: DRAW_OPEN.load(Ordering::Relaxed),
    }
}

/// The pages a committed draw for a budget node outside the system reserve may
/// take from the free pool now, those above the committed draws' floor while a
/// swap service has registered swap slots (`QUERY_POOL_STATUS` `data[16]`;
/// services/memmgr/docs/memory-pool.md § Commit, Overcommit).
fn draw_room_pages(l: &MemLedger) -> u64
{
    l.draw_room(l.draw_floor(pool_total_pages()))
}

/// Recompute the pressure level from the free pages outside `promised`, and
/// the draw room, after a receive thread's turn
/// ([`free_pool::Ledger::pressure_state`]), and, when the level changed or
/// the draw room opened ([`PressureState::signal`]), start the pass that
/// sends every registrant the bits it registered for what happened, its level
/// bits for the change and its draw-room bits for the opening
/// ([`PressureBits::for_signal`]); then run one slice of that pass, at most
/// [`PRESSURE_SLICE`] records, so a turn's hold of G stays bounded whatever
/// the number of processes ([`free_pool::Ledger::pressure_step`])
/// (services/memmgr/docs/memory-pool.md § Memory pressure). A Notification
/// send never blocks, so no client can hold memmgr here; a send that fails (a
/// cap the client revoked) is dropped.
fn signal_pressure(held: &mut Held, answer: &mut Answer)
{
    let mut last = last_pressure_state();
    let mut now = held.pressure_state(last, pool_total_pages());
    if last.signal(now).any() || held.pressure_due()
    {
        // A slice of the pass is due: the reply goes first, and everything is
        // read again past the undo its failure ran and what other receive
        // threads recorded while the flush released G.
        answer.flush(held);
        last = last_pressure_state();
        now = held.pressure_state(last, pool_total_pages());
    }
    let l: &mut MemLedger = held;
    // The records of windows a shared fault filled leave the chain of
    // windows with a reserved chunk, which only an exclusive holder writes
    // (services/memmgr/docs/memory-pool.md § Superpage windows).
    l.pool.prune_filled(&mut l.arena);
    // Below NORMAL the cached runs go back to the pool, where every
    // selection reaches them (§ Per-CPU caches), and so do the runs reserved
    // for superpage windows' chunks (§ Superpage windows), [`RELEASE_WINDOWS`]
    // windows a turn, the oldest first, so a turn's hold stays bounded; a
    // selection that comes up short releases more itself.
    if now.level != PressureLevel::Normal && l.pool.listed_pages() > 0
    {
        l.pool.drain_caches(&mut l.arena);
    }
    if now.level != PressureLevel::Normal && l.pool.reserved_pages() > 0
    {
        l.release_windows(RELEASE_WINDOWS, Cuts);
    }
    if now.draw_open
    {
        // A committed draw short from here on is noted again.
        l.clear_short_draw();
    }
    DRAW_OPEN.store(now.draw_open, Ordering::Relaxed);
    // Without a change of level this stores the level already stored.
    PRESSURE.store(pressure_wire(now.level), Ordering::Relaxed);
    l.note_pressure(last.signal(now));
    let _ = l.pressure_step(PRESSURE_SLICE, |cap, bits| {
        let _ = syscall::notification_send(cap, bits);
    });
}

/// Register the caller's pressure Notification: `data[0]` the nonzero bits
/// to send on a change of level, `data[1]` those to send on an opening of the
/// draw room, `0` for none, each within the low 32 bits
/// ([`PressureBits::from_words`]), `caps[0]` a Notification cap with Notify,
/// which [`dispatch`] passes as `caps` (services/memmgr/docs/ipc-interface.md § Label 11). A
/// registration replaces the caller's earlier one, whose cap is deleted, so
/// a client holds one slot of memmgr's `CSpace` however often it registers.
/// A refused cap is deleted.
fn handle_register_pressure(l: &mut MemLedger, req: &IpcMessage, caps: &[u64], answer: &mut Answer)
{
    let Some(&cap) = caps.first()
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let bits = PressureBits::from_words(req.word(0), req.word(1));
    let rec = l.find(req.badge);
    let Some(prior) = rec
        .zip(bits)
        .filter(|_| is_notify_cap(cap))
        .and_then(|(rec, bits)| l.set_pressure(rec, cap, bits))
    else
    {
        let _ = syscall::cap_delete(cap);
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if prior != 0
    {
        let _ = syscall::cap_delete(prior);
    }
    answer.set_status(memmgr_errors::SUCCESS);
}

// ── Node handles ─────────────────────────────────────────────────────────────

/// The handle state a node handle's badge names. `None` for a key no state
/// carries any more (released, or its owner gone): every handle to it is
/// refused from then on.
fn handle_of(l: &MemLedger, badge: u64) -> Option<(NodeIdx, NodeHandle)>
{
    let h = l.find_handle(badge)?;
    Some((h, l.handle(h)?))
}

/// The handle state a node handle's badge names, full or charge-only
/// (`memmgr_labels::NODE_CHARGE_ONLY`), for the labels a charge-only handle
/// is served and the charge of a grant: the state keyed by the full handle
/// over the badge's identity. Every other node label looks the badge up whole
/// ([`handle_of`]), so a charge-only badge names no state there.
fn charge_handle_of(l: &MemLedger, badge: u64) -> Option<(NodeIdx, NodeHandle)>
{
    let full = Badge::with_identity_bits(
        memmgr_labels::NODE_HANDLE,
        memmgr_labels::NODE_HANDLE_RIGHTS,
        Badge::from_raw(badge).identity(),
    );
    handle_of(l, full.raw())
}

/// `NODE_SET_MAX`: set the max of the handle's node to `data[0]`, clamped to
/// its usage plus its parent chain's headroom, and reply the max it took
/// (services/memmgr/docs/ipc-interface.md § Label 14), and on a reserve
/// sub-node first to its current max, which keeps its bound on the reserve.
/// Lowering it reclaims and kills nothing; a max at or below the usage
/// signals the node's limit event ([`signal_limits`]).
fn handle_node_set_max(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let Some((_, s)) = handle_of(l, req.badge)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let Some(max) = l.set_node_max(s.node, req.word(0))
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    note_limit_check(l, s.node, 0);
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, max)
        .build();
    answer.set(reply);
}

// The weight range and the depth bound the wire states are the ledger's.
const _: () = assert!(
    memmgr_labels::NODE_WEIGHT_MIN == free_pool::budget::WEIGHT_MIN
        && memmgr_labels::NODE_WEIGHT_DEFAULT == free_pool::budget::WEIGHT_DEFAULT
        && memmgr_labels::NODE_WEIGHT_MAX == free_pool::budget::WEIGHT_MAX
        && memmgr_labels::MAX_NODE_DEPTH == free_pool::budget::MAX_NODE_DEPTH
);

/// `NODE_SET_RECLAIM`: set the floor of the handle's node to `data[0]` pages
/// and its weight to `data[1]`, and reply both
/// (services/memmgr/docs/ipc-interface.md § Label 32). A weight outside
/// `NODE_WEIGHT_MIN..=NODE_WEIGHT_MAX` is refused. The floor reserves no free
/// page: it keeps eviction off the subtree's pages, and admission is
/// unchanged.
fn handle_node_set_reclaim(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let weight = u32::try_from(req.word(1))
        .ok()
        .filter(|w| (memmgr_labels::NODE_WEIGHT_MIN..=memmgr_labels::NODE_WEIGHT_MAX).contains(w));
    let set = weight
        .zip(handle_of(l, req.badge))
        .and_then(|(weight, (_, s))| l.set_node_reclaim(s.node, req.word(0), weight));
    let Some(weight) = set
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, req.word(0))
        .word(1, u64::from(weight))
        .build();
    answer.set(reply);
}

/// `NODE_CREATE` on a node handle and `CREATE_SUB_NODE` on a process badge:
/// make a sub-node, its slots charged to its parent as metadata, with the max
/// `data[0]` clamped to the parent chain's headroom, under the handle's node
/// or the caller's own, in the system
/// reserve when `data[1]` sets `SUB_NODE_RESERVE` (a reserve parent and a
/// finite max required; any other flag bit refused), and reply its max
/// and a handle to it (services/memmgr/docs/ipc-interface.md § Label 15,
/// § Label 19). The sub-node's handle state is owned by the owner of the
/// handle's state, or by the caller, and goes when that process does or on
/// `NODE_RELEASE`. A reply that does not reach the caller releases it.
fn handle_create_sub_node(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer, service_ep: u64)
{
    let (owner, parent) = if req.label & 0xFFFF == memmgr_labels::NODE_CREATE
    {
        match handle_of(l, req.badge)
        {
            Some((_, s)) => (l.find(s.owner), s.node),
            None => (None, NODE_NULL),
        }
    }
    else
    {
        let rec = l.find(req.badge);
        (
            rec,
            rec.and_then(|r| l.record(r))
                .map_or(NODE_NULL, |r| r.budget),
        )
    };
    let flags = req.word(1);
    let Some(owner) = owner.filter(|_| flags & !memmgr_labels::SUB_NODE_RESERVE == 0)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let Some(key) = mint_node_key(l)
    else
    {
        answer.set_status(memmgr_errors::QUOTA);
        return;
    };
    // The sub-node's slots are charged to the parent as metadata
    // (`free_pool::budget::charge_sub_node`), admitted here: `LIMIT` at a
    // max of its chain, `QUOTA` when the free pages are short.
    let meta = free_pool::budget::meta_cost(&l.arena, parent, SUB_NODE_SLOTS);
    if meta > 0
        && let Err(e) = admit_node(l, parent, meta)
    {
        answer.set_status(match e
        {
            ChargeError::Limit => memmgr_errors::LIMIT,
            ChargeError::Reserve => memmgr_errors::QUOTA,
        });
        return;
    }
    ensure_index(l);
    if !ensure_slots(l, SUB_NODE_SLOTS)
    {
        answer.set_status(memmgr_errors::QUOTA);
        return;
    }
    let membership = if flags & memmgr_labels::SUB_NODE_RESERVE == 0
    {
        free_pool::Membership::Outside
    }
    else
    {
        free_pool::Membership::Reserve
    };
    let h = match l.create_sub_node(owner, parent, req.word(0), key, membership)
    {
        Ok(h) => h,
        Err(NodeError::Parent) =>
        {
            answer.set_status(memmgr_errors::INVALID_ARGUMENT);
            return;
        }
        Err(NodeError::Depth) =>
        {
            answer.set_status(memmgr_errors::LIMIT);
            return;
        }
        Err(NodeError::NoSlot) =>
        {
            answer.set_status(memmgr_errors::QUOTA);
            return;
        }
    };
    let max = l
        .handle(h)
        .and_then(|s| free_pool::budget::node(&l.arena, s.node))
        .map_or(NO_MAX, |b| b.max);
    let Ok(cap) = syscall::cap_derive_badge(service_ep, syscall::RIGHTS_EP_SEND_GRANT, key)
    else
    {
        let _ = l.drop_handle(h);
        answer.set_status(memmgr_errors::QUOTA);
        return;
    };
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, max)
        .cap(cap)
        .build();
    // A reply that does not reach the caller leaves nothing but its owner's
    // list that can name the node: the undo drops it.
    answer.set_undoable(
        reply,
        Undo::SubNode {
            cap,
            handle: h,
            key,
        },
    );
}

/// `NODE_QUERY_USAGE`: reply the own pages, max and subtree pages of the
/// handle's node, its floor and weight, its subtree's evictable resident
/// pages, and the pages of its own charged for metadata (services/memmgr/docs/ipc-interface.md § Label 16).
fn handle_node_query_usage(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let found = charge_handle_of(l, req.badge).and_then(|(_, s)| {
        Some((
            free_pool::budget::node(&l.arena, s.node)?,
            l.node_reclaim(s.node)?,
        ))
    });
    let Some((node, (floor, weight, resident))) = found
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let counts = l.arena.counts(node.cells);
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, counts.own)
        .word(1, node.max)
        .word(2, counts.subtree)
        .word(3, floor)
        .word(4, u64::from(weight))
        .word(5, resident)
        .word(6, free_pool::budget::meta_pages(counts.meta))
        .build();
    answer.set(reply);
}

/// `NODE_REGISTER_LIMIT`: register `caps[0]`, a Notification with Notify,
/// to receive the bits `data[0]` on the limit event of the handle's node,
/// for the process whose memmgr SEND `caps[1]` is, with which the
/// registration goes; it replaces the earlier registration, whose cap is
/// deleted (services/memmgr/docs/ipc-interface.md § Label 17). A refused cap
/// is deleted.
fn handle_node_register_limit(
    l: &mut MemLedger,
    req: &IpcMessage,
    caps: &[u64],
    answer: &mut Answer,
    service_ep: u64,
)
{
    let &[cap, by_cap] = caps
    else
    {
        delete_caps(caps);
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let by_badge =
        cap_badge(service_ep, by_cap).filter(|&b| Badge::from_raw(b).kind() == Kind::CLIENT);
    let bits = req.word(0);
    let by = by_badge.and_then(|b| l.find(b));
    let target = handle_of(l, req.badge).map(|(h, _)| h);
    let (Some(h), Some(by)) = (target, by)
    else
    {
        let _ = syscall::cap_delete(cap);
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if bits == 0 || !is_notify_cap(cap)
    {
        let _ = syscall::cap_delete(cap);
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    if !ensure_slots(l, 1)
    {
        let _ = syscall::cap_delete(cap);
        answer.set_status(memmgr_errors::TOO_MANY_PROCESSES);
        return;
    }
    match l.set_limit(h, by, cap, bits)
    {
        Ok(prior) =>
        {
            if prior != 0
            {
                let _ = syscall::cap_delete(prior);
            }
            answer.set_status(memmgr_errors::SUCCESS);
        }
        Err(e) =>
        {
            let _ = syscall::cap_delete(cap);
            let label = match e
            {
                NodeError::NoSlot => memmgr_errors::TOO_MANY_PROCESSES,
                // `set_limit` makes no node, so no depth refusal reaches here.
                NodeError::Parent | NodeError::Depth => memmgr_errors::INVALID_ARGUMENT,
            };
            answer.set_status(label);
        }
    }
}

/// The badge of `cap`, a SEND on memmgr's endpoint `service_ep` a client
/// handed over (`SYS_ENDPOINT_BADGE`), deleting `cap` either way; `None`
/// when it is no cap on that endpoint.
fn cap_badge(service_ep: u64, cap: u64) -> Option<u64>
{
    let badge = syscall::endpoint_badge(service_ep, cap).ok();
    let _ = syscall::cap_delete(cap);
    badge
}

/// `NODE_RELEASE`: drop the handle state of a sub-node, so every handle to it
/// is refused from then on, and delete its limit cap
/// (services/memmgr/docs/ipc-interface.md § Label 18). Refused for a
/// process's own node, whose state goes with the process.
fn handle_node_release(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let Some((h, s)) = handle_of(l, req.badge)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let process_node = l
        .find(s.owner)
        .and_then(|rec| l.record(rec))
        .is_some_and(|r| r.budget == s.node);
    if process_node
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    // A grant charged to the node keeps its charge there until its holder
    // releases it; each holder is told the state ended by the retire step,
    // which takes the state's holders a bounded batch at a time
    // ([`retire_step`]).
    if let Some(cap) = l.drop_handle(h).filter(|&cap| cap != 0)
    {
        let _ = syscall::cap_delete(cap);
    }
    answer.set_status(memmgr_errors::SUCCESS);
}

/// `NODE_CHARGE_HANDLE`: derive and reply a charge-only handle
/// (`memmgr_labels::NODE_CHARGE_ONLY`) to the node of the handle, full or
/// charge-only, which names the same handle state and is refused once it
/// goes (services/memmgr/docs/ipc-interface.md § Label 33). A reply that does
/// not reach the caller deletes the cap.
fn handle_node_charge_handle(
    l: &mut MemLedger,
    req: &IpcMessage,
    answer: &mut Answer,
    service_ep: u64,
)
{
    let Some((_, s)) = charge_handle_of(l, req.badge)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let key = Badge::with_identity_bits(
        memmgr_labels::NODE_HANDLE,
        memmgr_labels::NODE_CHARGE_ONLY,
        Badge::from_raw(s.key).identity(),
    )
    .raw();
    let Ok(cap) = syscall::cap_derive_badge(service_ep, syscall::RIGHTS_EP_SEND_GRANT, key)
    else
    {
        answer.set_status(memmgr_errors::QUOTA);
        return;
    };
    answer.set_or_delete_caps(IpcMessage::builder(memmgr_errors::SUCCESS).cap(cap).build());
}

/// `REGISTER_DONATION_END`: register `caps[0]`, a Notification with Notify,
/// to receive the bits `data[0]` when the handle state of a node the caller
/// holds grants charged to ends, in place of its earlier registration, whose
/// cap is deleted (services/memmgr/docs/ipc-interface.md § Label 34). A
/// refused cap is deleted.
fn handle_register_donation_end(
    l: &mut MemLedger,
    req: &IpcMessage,
    caps: &[u64],
    answer: &mut Answer,
)
{
    let Some(&cap) = caps.first()
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let bits = req.word(0);
    let rec = l.find(req.badge);
    let Some(rec) = rec.filter(|_| bits != 0 && is_notify_cap(cap))
    else
    {
        let _ = syscall::cap_delete(cap);
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    if !ensure_slots(l, 1)
    {
        let _ = syscall::cap_delete(cap);
        answer.set_status(memmgr_errors::QUOTA);
        return;
    }
    match l.set_donation_end(rec, cap, bits)
    {
        Ok(prior) =>
        {
            if prior != 0
            {
                let _ = syscall::cap_delete(prior);
            }
            answer.set_status(memmgr_errors::SUCCESS);
        }
        Err(e) =>
        {
            let _ = syscall::cap_delete(cap);
            let label = match e
            {
                NodeError::NoSlot => memmgr_errors::QUOTA,
                // `set_donation_end` makes no node, so no depth refusal
                // reaches here.
                NodeError::Parent | NodeError::Depth => memmgr_errors::INVALID_ARGUMENT,
            };
            answer.set_status(label);
        }
    }
}

/// Whether `cap` is a Notification cap with Notify rights.
pub(crate) fn is_notify_cap(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok_and(|packed| {
        packed >> 32 == u64::from(syscall::CAP_TAG_NOTIFICATION)
            && packed & syscall::RIGHTS_NTF_NOTIFY != 0
    })
}

// ── Memory objects ───────────────────────────────────────────────────────────

/// Admit an attachment of `len` bytes, shared or private (`share`), by
/// `rec` (`free_pool::Ledger::admit_attach`): a private one as a committed
/// region of its length ([`admit_commit`]), a shared one its charge against
/// the max and only its page-table reservation and the metadata pages its
/// slots add against the free pages outside `promised`. A refusal rechecks
/// the deferred runs once, as [`admit`] does.
fn admit_attach(l: &mut MemLedger, rec: NodeIdx, len: u64, share: Share)
-> Result<(), ChargeError>
{
    let reserve = l.growth_floor(pool_total_pages());
    let r = l.admit_attach(rec, len, share, reserve).or_else(|e| {
        if recheck_deferred(l) == 0
        {
            return Err(e);
        }
        l.admit_attach(rec, len, share, reserve)
    });
    let refused = if r.is_ok()
    {
        0
    }
    else
    {
        grow_need(0, len)
            .charged()
            .saturating_add(region_meta(l, rec, Commit::Committed))
    };
    note_admission(l, rec, refused);
    r
}

/// `SEAL_OBJECT`: seal grants of the caller into a memory object and reply
/// its pages and an object handle to it (services/memmgr/docs/ipc-interface.md
/// § Label 27). The grants' caps the caller handed back were deleted by
/// [`dispatch`], so each grant passes [`quiescent`] unless the caller kept a
/// cap to it, a mapping or a retype; one that does not refuses the seal whole,
/// since a process that can still write a frame could change an object others
/// map. A phys-class caller is refused: a device it programmed may write the
/// frames. The seal maps nothing: memmgr reads an object's pages through its
/// caps on the frames (services/memmgr/docs/memory-pool.md § Memory objects,
/// Copies). A reply that does not reach the caller undoes the seal
/// (`free_pool::Ledger::unseal_object`), so a caller whose call was
/// interrupted repeats it.
fn handle_seal_object(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer, service_ep: u64)
{
    if is_phys_class(req.badge)
    {
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }
    let count = req.word(0) as usize;
    let Some(rec) = l.find(req.badge).filter(|_| {
        count != 0
            && count as u64 <= memmgr_labels::SEAL_OBJECT_MAX_GRANTS
            && count < req.word_count()
    })
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let mut words = [0u64; memmgr_labels::SEAL_OBJECT_MAX_GRANTS as usize];
    for (i, id) in words.iter_mut().take(count).enumerate()
    {
        *id = req.word(i.saturating_add(1));
    }
    let ids = words.get(..count).unwrap_or_default();
    let all_quiescent = ids.iter().all(|&id| {
        l.granted_frame(rec, id).is_some_and(|(_, f)| {
            quiescent(&FreeRun {
                cap_slot: f.cap_slot,
                page_count: u64::from(f.page_count),
                phys_base: f.phys_base,
            })
        })
    });
    if !all_quiescent
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    let Some(key) = mint_object_key(l)
    else
    {
        answer.set_status(memmgr_errors::QUOTA);
        return;
    };
    ensure_index(l);
    let sealed = if ensure_slots(l, HANDLE_SLOTS)
    {
        l.seal_object(rec, ids, key)
    }
    else
    {
        Err(SealError::NoSlot)
    };
    let obj = match sealed
    {
        Ok(obj) => obj,
        Err(e) =>
        {
            // `rec` came from `find` above, so `NoRecord` cannot arise.
            let label = match e
            {
                SealError::NoSlot => memmgr_errors::QUOTA,
                SealError::Grants | SealError::NoRecord => memmgr_errors::INVALID_ARGUMENT,
            };
            answer.set_status(label);
            return;
        }
    };
    let Ok(cap) = syscall::cap_derive_badge(service_ep, syscall::RIGHTS_EP_SEND_GRANT, key)
    else
    {
        let _ = l.unseal_object(rec, obj);
        answer.set_status(memmgr_errors::QUOTA);
        return;
    };
    let reply = IpcMessage::builder(memmgr_errors::SUCCESS)
        .word(0, l.object_pages(obj))
        .cap(cap)
        .build();
    // A reply that does not reach the caller leaves nothing that can name the
    // object: the undo gives the caller its grants back.
    answer.set_undoable(reply, Undo::Seal { cap, rec, obj });
}

/// Retire whole each memory object nothing names any more: send each of its
/// frames to the pool, or the deferred list ([`quiescent`];
/// `free_pool::Ledger::retire_drained`). An object holds at most
/// `SEAL_OBJECT_MAX_GRANTS` runs, and a turn queues one at most: a request
/// drops the last name of one object at most, and a teardown's batch ends at
/// the step that queues one (`free_pool::Ledger::teardown`). Run with G held
/// from the request's handling on, before the reply is sent, and again right
/// after the undo of a reply that was not delivered, at whichever step sent
/// it ([`Answer::settle`]), so no request after the one that dropped an
/// object's last name finds its frames still charged.
fn retire_objects(l: &mut MemLedger)
{
    let _ = l.retire_drained(OBJECT_WHOLE, run_windows, quiescent);
}

/// The retire step of a turn's tail, after the request's handler. The memory
/// object the request queued retires whole, before the reply
/// ([`retire_objects`]); one place retires every object, so no path that
/// drops an object's last name (`OBJECT_RELEASE`, a sealer's death, the last
/// attachment's unregistering or its process's death) leaves its frames
/// charged. Then, after the reply, one batch of at most [`TEARDOWN_STEPS`]
/// holders of node handle states dropped with holders are each sent their
/// donation-end Notification and their link freed
/// (`free_pool::Ledger::retire_released`); what is left waits for the next
/// turn, and the receive of the thread that left it is bounded ([`serve`]),
/// so it goes on with no request arriving.
fn retire_step(held: &mut Held, answer: &mut Answer)
{
    retire_objects(held);
    if !held.retire_due()
    {
        return;
    }
    answer.flush(held);
    let _ = held.retire_released(TEARDOWN_STEPS, |cap, bits| {
        let _ = syscall::notification_send(cap, bits);
    });
}

/// `ATTACH_OBJECT`: attach pages of the memory object the handle in `caps`
/// names, or of the zero object with no cap, as a region of the caller
/// (services/memmgr/docs/ipc-interface.md § Label 28). The handle is deleted
/// on every path. The region is admitted ([`admit_attach`]) and charged as a
/// committed region of its length; nothing is mapped until a fault
/// ([`attachment_fault`]). A shared attachment is never writable, no
/// attachment is writable and executable both (W^X, as `REGISTER_REGION`),
/// and a zero-object one is never executable: an executable leaf's grant lets
/// a text write of `SYS_THREAD_WRITE_MEM` patch a frame no other leaf maps,
/// and only an object's frames are mapped with the kernel's shared-text mark,
/// which refuses that write ([`map_origin`]). A reply that does not reach the caller
/// detaches the region again, so a caller whose call was interrupted repeats
/// it.
fn handle_attach_object(
    l: &mut MemLedger,
    req: &IpcMessage,
    caps: &[u64],
    answer: &mut Answer,
    service_ep: u64,
)
{
    // The handle's badge, read first, which deletes the cap.
    let handle = caps.first().map(|&cap| cap_badge(service_ep, cap));
    let va_base = req.word(0);
    let len = req.word(1);
    let prot = req.word(2);
    let first_page = req.word(3);
    let flags = req.word(4);
    let share = if flags & memmgr_labels::ATTACH_PRIVATE == 0
    {
        Share::Shared
    }
    else
    {
        Share::Private
    };
    if len == 0
        || !va_base.is_multiple_of(PAGE_SIZE)
        || !len.is_multiple_of(PAGE_SIZE)
        || va_base.checked_add(len).is_none()
        || prot & !(MAP_READ | MAP_WRITABLE | MAP_EXECUTABLE) != 0
        || prot & (MAP_WRITABLE | MAP_EXECUTABLE) == MAP_WRITABLE | MAP_EXECUTABLE
        || (handle.is_none() && prot & MAP_EXECUTABLE != 0)
        || flags & !memmgr_labels::ATTACH_PRIVATE != 0
        || (share == Share::Shared && prot & MAP_WRITABLE != 0)
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    }
    let Some(rec) = l.find(req.badge)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    // The object's slot, or for the zero object the zero frame's, and
    // whether this request took that zero frame.
    let found = match handle
    {
        None => attach_zero_frame(l, len / PAGE_SIZE),
        Some(badge) => badge
            .filter(|&b| ipc::badge::Badge::from_raw(b).kind() == memmgr_labels::OBJECT_HANDLE)
            .and_then(|b| l.find_object(b))
            .map(|object| (object, false))
            .ok_or(memmgr_errors::INVALID_ARGUMENT),
    };
    let (object, fresh) = match found
    {
        Ok(found) => found,
        Err(label) =>
        {
            answer.set_status(label);
            return;
        }
    };
    // A refused request gives back the zero frame it took.
    let mut refuse = |l: &mut MemLedger, label: u64| {
        if fresh
        {
            drop_zero_frame(l, object);
        }
        answer.set_status(label);
    };
    if let Err(e) = admit_attach(l, rec, len, share)
    {
        refuse(l, commit_refusal(e));
        return;
    }
    let region = DemandRegion {
        va_base,
        len,
        prot,
        evict: Evict::Never,
    };
    let source = Attachment {
        object,
        first_page,
        share,
    };
    let reg = match attach_region(l, rec, region, source)
    {
        Ok(reg) => reg,
        Err(label) =>
        {
            refuse(l, label);
            return;
        }
    };
    // As in [`handle_register_region`]: nothing faults in it before the undo.
    answer.set_undoable(
        IpcMessage::new(memmgr_errors::SUCCESS),
        Undo::Region {
            rec,
            reg,
            zero: fresh.then_some(object),
        },
    );
}

/// Record `region` of process `rec` as an attachment of `source`
/// ([`MemLedger::attach_object`]), growing the arena once when it is full.
///
/// # Errors
/// The label of the error reply: `QUOTA` when the arena cannot grow,
/// `LIMIT` past the mapping bound, `INVALID_ARGUMENT` for an overlapping
/// range or pages outside the object.
fn attach_region(
    l: &mut MemLedger,
    rec: NodeIdx,
    region: DemandRegion,
    source: Attachment,
) -> Result<NodeIdx, u64>
{
    let mut result = l.attach_object(rec, region, source);
    // The region's slot and its commitment's.
    if result == Err(RegionError::NoSlot) && ensure_slots(l, 2)
    {
        result = l.attach_object(rec, region, source);
    }
    result.map_err(|e| match e
    {
        RegionError::NoSlot => memmgr_errors::QUOTA,
        RegionError::MapBound => memmgr_errors::LIMIT,
        RegionError::Overlap
        | RegionError::NoRecord
        | RegionError::NoObject
        | RegionError::OutsideObject => memmgr_errors::INVALID_ARGUMENT,
    })
}

/// The zero frame a zero-object attachment of `pages` pages maps, and
/// whether it was taken for this attachment: the fullest whose span still
/// takes the pages ([`MemLedger::zero_frame_for`]), or else a new one, a page
/// taken from the pool and zeroed, kept for memmgr's life and charged to no
/// budget node, as the arena's pages are, unless the request that took it is
/// refused ([`drop_zero_frame`])
/// (services/memmgr/docs/memory-pool.md § Memory objects, Mapping bound).
///
/// # Errors
/// The label of the error reply: `LIMIT` for more pages than one zero frame
/// backs, `OUT_OF_MEMORY_BEST_EFFORT` when the pool cannot spare the page or
/// its zero fails, `QUOTA` when the arena cannot grow for its record.
fn attach_zero_frame(l: &mut MemLedger, pages: u64) -> Result<(NodeIdx, bool), u64>
{
    if let Some(zero) = l.zero_frame_for(pages)
    {
        return Ok((zero, false));
    }
    if pages > ZERO_FRAME_SPAN
    {
        return Err(memmgr_errors::LIMIT);
    }
    let grant =
        select(l, 1, Fit::Contiguous).map_err(|_| memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT)?;
    let (outer, taken, phys) = grant.entries[0];
    if zero_run(outer, u64::from(taken)).is_err()
    {
        return_taken(l, outer, taken, phys);
        return Err(memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT);
    }
    let mut added = l.add_zero_frame(outer, phys);
    if added == Err(RegionError::NoSlot) && ensure_slots(l, 1)
    {
        added = l.add_zero_frame(outer, phys);
    }
    if let Ok(zero) = added
    {
        return Ok((zero, true));
    }
    return_taken(l, outer, taken, phys);
    Err(memmgr_errors::QUOTA)
}

/// Give zero frame `zero`'s page back to the pool once it backs no
/// attachment ([`MemLedger::remove_zero_frame`]), for a request refused after
/// it took the frame; a frame still backing one is kept.
fn drop_zero_frame(l: &mut MemLedger, zero: NodeIdx)
{
    if let Some(z) = l.remove_zero_frame(zero)
    {
        return_taken(l, z.cap_slot, 1, z.phys_base);
    }
}

/// Hand a memory-object label (`SEAL_OBJECT` to `OBJECT_RELEASE`,
/// `OBJECT_READ`, `FILL_REGION`) to its handler, as [`route`] does.
fn route_object(
    l: &mut MemLedger,
    opcode: u64,
    req: &IpcMessage,
    kept: &[u64],
    answer: &mut Answer,
    service_ep: u64,
)
{
    match opcode
    {
        memmgr_labels::SEAL_OBJECT => handle_seal_object(l, req, answer, service_ep),
        memmgr_labels::ATTACH_OBJECT => handle_attach_object(l, req, kept, answer, service_ep),
        memmgr_labels::OBJECT_READ => object::handle_object_read(l, req, kept, answer, service_ep),
        memmgr_labels::FILL_REGION => object::handle_fill_region(l, req, kept, answer, service_ep),
        _ => handle_object_release(l, req, answer),
    }
}

/// `OBJECT_RELEASE`: drop the handle state of the object the handle names,
/// so every handle to it is refused from then on; its frames are freed, pooled
/// or deferred, once no region attaches it
/// (services/memmgr/docs/ipc-interface.md § Label 29).
fn handle_object_release(l: &mut MemLedger, req: &IpcMessage, answer: &mut Answer)
{
    let Some(obj) = l.find_object(req.badge)
    else
    {
        answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let _ = l.release_object(obj);
    answer.set_status(memmgr_errors::SUCCESS);
}

// ── Reply helpers ────────────────────────────────────────────────────────────

// ── The turn's answer ────────────────────────────────────────────────────────

/// What undoes a request's effect when the reply that tells its caller of it
/// is not delivered: the caller is gone, or its `CSpace` cannot take the
/// reply's caps, and the kernel woke it with a transfer failure instead
/// (services/memmgr/docs/memory-pool.md § Receive loop). Each variant is the
/// effect of one handler, which records it beside its reply
/// ([`Answer::set_undoable`]).
enum Undo
{
    /// `REQUEST_MEMORY_CAPS`: the grant's frame descriptors on `rec`, its
    /// runs, and the inner derivations its reply moves.
    Grant
    {
        rec: NodeIdx,
        grant: Grant,
        inner: [u64; MAX_GRANT_RUNS],
    },
    /// `REGISTER_PROCESS`: the record of `badge`, the SEND cap the reply
    /// moves, and the node handle it moves with `REGISTER_NODE_HANDLE`.
    Registration
    {
        badge: u64,
        send_cap: u64,
        handle_cap: Option<u64>,
    },
    /// A committed `REGISTER_REGION` or an `ATTACH_OBJECT`: the region, and
    /// the zero frame the attachment took for it.
    Region
    {
        rec: NodeIdx,
        reg: NodeIdx,
        zero: Option<NodeIdx>,
    },
    /// `EXTEND_REGION`: the growth of `reg` from `len`, whose high-water
    /// mark was `high`.
    Extend
    {
        rec: NodeIdx,
        reg: NodeIdx,
        len: u64,
        high: u64,
    },
    /// `NODE_CREATE` and `CREATE_SUB_NODE`: the handle state, the key it
    /// was minted with, and the cap the reply moves.
    SubNode
    {
        cap: u64, handle: NodeIdx, key: u64
    },
    /// `SEAL_OBJECT`: the object made of `rec`'s grants, and the handle cap
    /// the reply moves.
    Seal
    {
        cap: u64,
        rec: NodeIdx,
        obj: NodeIdx,
    },
}

impl Undo
{
    /// Take back the request's effect. No request for the process the request
    /// acted for has run since, as its stripe is still held, so nothing has
    /// faulted in, mapped or named what it made; a node handle's state, which
    /// its owner's teardown can drop meanwhile, is checked first
    /// (services/memmgr/docs/memory-pool.md § Receive loop, A reply not
    /// delivered).
    fn run(self, l: &mut MemLedger)
    {
        match self
        {
            Self::Grant { rec, grant, inner } =>
            {
                pop_frames(l, rec, grant.count);
                rollback_grant(l, &grant, inner.get(..grant.count).unwrap_or_default());
            }
            Self::Registration {
                badge,
                send_cap,
                handle_cap,
            } =>
            {
                delete_cap(send_cap);
                if let Some(cap) = handle_cap
                {
                    delete_cap(cap);
                }
                drop_new_record(l, badge);
            }
            Self::Region { rec, reg, zero } =>
            {
                let _ = l.remove_region(rec, reg, quiescent);
                if let Some(zero) = zero
                {
                    drop_zero_frame(l, zero);
                }
            }
            Self::Extend {
                rec,
                reg,
                len,
                high,
            } =>
            {
                let _ = l.undo_extend(rec, reg, len, high, quiescent);
            }
            Self::SubNode { cap, handle, key } =>
            {
                delete_cap(cap);
                // The state's owner can be another process than the one whose
                // stripe the request held (`NODE_CREATE` on a handle another
                // process owns), so its teardown may have dropped the state
                // already, and its slot may hold another state by now.
                if l.handle(handle).is_some_and(|s| s.key == key)
                {
                    let _ = l.drop_handle(handle);
                }
            }
            Self::Seal { cap, rec, obj } =>
            {
                delete_cap(cap);
                let _ = l.unseal_object(rec, obj);
            }
        }
    }
}

/// A turn's answer to the caller of its request: the reply its handler sets,
/// which the receive thread sends with its next receive (`SYS_IPC_REPLY_RECV`),
/// or alone before a step of the turn's tail that has work to do
/// ([`Self::flush`]), the [`Undo`] of the request's effect, run as soon as
/// the send reports the reply undelivered, and the stripe of the process the
/// request acts for, held until the reply is settled
/// (services/memmgr/docs/memory-pool.md § Receive loop, § Concurrency). One
/// per receive thread, which alone sends through it; a handler sets at most
/// one reply.
struct Answer
{
    reply: ipc::serve::Reply,
    undo: Option<Undo>,
    /// A cap the reply names without moving it, a fault redirect's copy of
    /// the swap service's endpoint, deleted once the reply is sent.
    named: Option<u64>,
    /// The stripe the turn's request took before G ([`STRIPES`]), released
    /// once its reply is settled.
    stripe: Option<StripeGuard<'static>>,
    /// memmgr's service endpoint, on which every receive waits.
    ep: u64,
    /// This thread's registered IPC buffer page ([`Self::new`]'s contract).
    ipc_buf: *mut u64,
    /// This thread's chunk buffer and chunk window.
    space: ChunkSpace,
    /// This thread's cache of free demand-chunk runs (`free_pool::FreePool`),
    /// [`NODE_NULL`] while it has none.
    cache: NodeIdx,
    /// The order of the nodes from which this thread's cache is refilled, its
    /// CPU's first ([`node_order`]).
    order: NodeOrder,
    /// This thread's cache of free arena slots, from which its demand faults
    /// record their runs first ([`refill_slots`]).
    slots: SlotCache,
    /// The record and region slots the turn's fault found with G held shared
    /// and handed to its exclusive hold ([`record_shared`], [`fault_region`]),
    /// cleared at each turn's start.
    found: Option<(NodeIdx, NodeIdx)>,
    /// The runs of the window the turn's fault recorded with G held shared
    /// ([`record_shared`]), which [`shared_fault`] places, or an exclusive
    /// hold settles when it could not ([`place_unplaced`]); kept here so the
    /// window is written once and not copied.
    runs: WindowRuns,
    /// memmgr's used `CSpace` slots when the last receive returned, on a
    /// one-CPU system ([`sole_receiver_cspace_used`]).
    #[cfg(debug_assertions)]
    used_at_receive: Option<u64>,
}

impl Answer
{
    /// An empty answer, sent through `ipc_buf` by receives on `ep`, which
    /// memmgr's other receive threads share, with `space` the thread's chunk
    /// buffer and chunk window ([`Self::space`]).
    ///
    /// # Safety
    /// `ipc_buf` must point to the calling thread's 4 KiB-aligned IPC buffer
    /// page as registered via `syscall::ipc_buffer_set`, and the answer must
    /// stay on that thread, the only one that sends through it.
    const unsafe fn new(ep: u64, ipc_buf: *mut u64, space: ChunkSpace) -> Self
    {
        Self {
            reply: ipc::serve::Reply::pooled(),
            undo: None,
            named: None,
            stripe: None,
            ep,
            ipc_buf,
            space,
            cache: NODE_NULL,
            order: NodeOrder::ONE_NODE,
            slots: SlotCache::EMPTY,
            found: None,
            runs: WindowRuns::EMPTY,
            #[cfg(debug_assertions)]
            used_at_receive: None,
        }
    }

    /// This thread's chunk buffer and chunk window, borrowed through the
    /// answer.
    fn space(&mut self) -> &mut ChunkSpace
    {
        &mut self.space
    }

    /// Answer the caller with `msg`.
    #[expect(
        clippy::large_types_passed_by_value,
        reason = "`ipc::serve::Reply` takes the message by value; a reference here would add a copy"
    )]
    fn set(&mut self, msg: IpcMessage)
    {
        self.reply.set(msg);
    }

    /// Answer the caller with the label `status` alone.
    fn set_status(&mut self, status: u64)
    {
        self.reply.set_status(status);
    }

    /// Answer the caller with `msg`, whose caps memmgr keeps no use for: a
    /// reply that is not delivered deletes them.
    #[expect(
        clippy::large_types_passed_by_value,
        reason = "`ipc::serve::Reply` takes the message by value; a reference here would add a copy"
    )]
    fn set_or_delete_caps(&mut self, msg: IpcMessage)
    {
        self.reply.set_or_delete_caps(msg);
    }

    /// Answer the caller with `msg`, the report of an effect that `undo`
    /// takes back when the reply is not delivered.
    #[expect(
        clippy::large_types_passed_by_value,
        reason = "`ipc::serve::Reply` takes the message by value; a reference here would add a copy"
    )]
    fn set_undoable(&mut self, msg: IpcMessage, undo: Undo)
    {
        self.reply.set(msg);
        self.undo = Some(undo);
    }

    /// Answer the caller with `msg`, which names `cap` without moving it:
    /// the answer deletes `cap` once the reply is sent.
    #[expect(
        clippy::large_types_passed_by_value,
        reason = "`ipc::serve::Reply` takes the message by value; a reference here would add a copy"
    )]
    fn set_naming(&mut self, msg: IpcMessage, cap: u64)
    {
        self.reply.set(msg);
        self.named = Some(cap);
    }

    /// Send the reply now, when one is set, before a step of the turn's tail
    /// that has work to do: alone (`SYS_IPC_REPLY`, [`ipc::serve::Reply::pooled`]),
    /// so a call waiting on the endpoint stays queued for a free receive
    /// thread, and with G released for the send ([`release_for`]). The undo
    /// runs here, under G again, when the reply is not delivered, and the
    /// stripe is released once it is settled.
    fn flush(&mut self, held: &mut Held)
    {
        if !self.reply.is_set()
        {
            return;
        }
        let (reply, ep, ipc_buf) = (&mut self.reply, self.ep, self.ipc_buf);
        // SAFETY: ipc_buf is this thread's registered IPC buffer page, and
        // this is the answer's own thread (Self::new's contract).
        release_for(held, || unsafe { reply.flush(ep, ipc_buf) });
        self.settle(held);
    }

    /// Send the reply now, when one is set, alone, with G not held, and
    /// release the stripe: before the tail of a turn whose fault was served
    /// with G held shared ([`shared_fault`]), and before the top-up of
    /// [`Self::next_request`]. The reply has no undo and names no cap, so the
    /// send needs neither G nor the stripe.
    fn flush_unheld(&mut self)
    {
        debug_assert!(self.undo.is_none() && self.named.is_none());
        if self.reply.is_set()
        {
            // SAFETY: as in flush.
            unsafe { self.reply.flush(self.ep, self.ipc_buf) };
        }
        self.stripe = None;
    }

    /// End the turn and take the next request, into `req`: the next call on
    /// memmgr's endpoint, waiting up to `timeout_ms` milliseconds (`0`:
    /// without bound). With G held (`held`), a reply with an undo, or one
    /// naming a cap the answer deletes, is sent and settled first
    /// ([`Self::flush`]), and G is released; a turn whose fault was served
    /// with G held shared ends with no hold and a reply that has neither. The
    /// stripe is released next. After a turn that held G exclusively, the
    /// headroom of memmgr's `CSpace` is read and, when it is short, topped up
    /// ([`hold_cspace_headroom`]), the reply first sent alone; a turn served
    /// under a shared hold alone takes no slot ([`shared_fault`]), so it
    /// cannot have made the headroom short and skips the read. A reply still
    /// set goes with the receive.
    ///
    /// # Errors
    /// [`ipc::serve::next_request_timeout`]'s.
    fn next_request(
        &mut self,
        held: Option<Held>,
        timeout_ms: u64,
        req: &mut IpcMessage,
        self_cspace: u64,
    ) -> Result<(), i64>
    {
        let exclusive = held.is_some();
        if let Some(mut held) = held
        {
            if self.undo.is_some() || self.named.is_some()
            {
                self.flush(&mut held);
            }
            signal_limits(&mut held);
            // G before the stripe: the reverse of the order they are taken in.
            drop(held);
        }
        self.stripe = None;
        #[cfg(debug_assertions)]
        if !exclusive
            && let Some(before) = self.used_at_receive
            && let Some(now) = sole_receiver_cspace_used(self_cspace)
        {
            debug_assert!(
                now <= before,
                "a turn served under a shared hold of G took a CSpace slot"
            );
        }
        if exclusive && cspace_short(self_cspace)
        {
            // As a tail step with work to do, the top-up sends the reply
            // first, alone.
            self.flush_unheld();
            hold_cspace_headroom(self_cspace);
        }
        // SAFETY: as in flush.
        let got = unsafe {
            ipc::serve::next_request_timeout(
                self.ep,
                &mut self.reply,
                self.ipc_buf,
                timeout_ms,
                req,
            )
        };
        #[cfg(debug_assertions)]
        {
            self.used_at_receive = sole_receiver_cspace_used(self_cspace);
        }
        got
    }

    /// After a send: run the undo of a reply that was not delivered, and
    /// retire whole any memory object it queued ([`retire_objects`]), whichever
    /// step of the tail sent the reply; drop the undo otherwise; delete the
    /// cap the reply named; then release the request's stripe.
    fn settle(&mut self, l: &mut MemLedger)
    {
        if let Some(undo) = self.undo.take()
            && self.reply.undelivered()
        {
            undo.run(l);
            retire_objects(l);
        }
        if let Some(cap) = self.named.take()
        {
            delete_cap(cap);
        }
        self.stripe = None;
    }
}

// ── Main loop ────────────────────────────────────────────────────────────────

/// General-allocation headroom of memmgr's own `CSpace` below which it tops
/// the slot-page pool up from its own pool, before the slots of the receives
/// in flight ([`cspace_low_water`]). Every grant splits a frame and derives
/// an inner, each a slot, so a burst of requests draws slots fast; the mark
/// covers a full reply's worth of grants many times over.
const CSPACE_LOW_WATER: u64 = 256;

/// The headroom [`hold_cspace_headroom`] keeps: [`CSPACE_LOW_WATER`], and for
/// every receive thread a message's caps, since each receive in flight may
/// land one message's caps in memmgr's `CSpace` whatever the others take,
/// and the splits of a cache refill, which runs with G released
/// ([`refill_cache`]).
fn cspace_low_water() -> u64
{
    let per_thread =
        syscall_abi::CSPACE_IPC_RECV_RESERVE.saturating_add(u64::from(free_pool::CACHE_CHUNKS_MAX));
    CSPACE_LOW_WATER
        .saturating_add(per_thread.saturating_mul(RECEIVE_THREADS.load(Ordering::Relaxed)))
}

/// Pool pages one top-up donates (`CSPACE_SLOTS_PER_PAGE` slots each).
const CSPACE_TOPUP_PAGES: u32 = 16;

/// Free slots of memmgr's `CSpace` a general allocation may take: capacity
/// less populated slots less the IPC receive reserve.
fn cspace_headroom(self_cspace: u64) -> u64
{
    let capacity =
        syscall::cap_info(self_cspace, syscall_abi::CAP_INFO_CSPACE_CAPACITY).unwrap_or(0);
    let used =
        syscall::cap_info(self_cspace, syscall_abi::CAP_INFO_CSPACE_USED).unwrap_or(capacity);
    capacity
        .saturating_sub(used)
        .saturating_sub(syscall_abi::CSPACE_IPC_RECV_RESERVE)
}

/// Keep memmgr's `CSpace` above [`CSPACE_LOW_WATER`] general slots, with a
/// page of growth budget beyond them for its body arena, by
/// donating pool frames to its slot-page pool (augment-mode
/// `cap_create_cspace`), so its own splits and derivations never meet an
/// exhausted `CSpace` and its receives keep the IPC receive reserve
/// (services/memmgr/docs/memory-pool.md § `CSpace` headroom). The donated
/// pages leave the free pool for good, like the metadata arena's: they stay
/// in `pool_total` as memmgr-owned metadata. memmgr cannot ask anyone else
/// for this memory, which is why it funds itself from its own pool. A
/// failed top-up (no contiguous run, or the augment refused) is retried
/// after the next turn that holds G exclusively; a refused augment returns
/// the frame to the pool.
///
/// The headroom is read with G released, after a turn that held G
/// exclusively has taken its slots and before its thread's next receive
/// ([`Answer::next_request`], [`cspace_short`]), so a turn holds G across
/// none of its reads; G is taken here only for a top-up. Only such a turn
/// takes slots: one served under a shared hold of G alone takes none
/// ([`shared_fault`]).
fn hold_cspace_headroom(self_cspace: u64)
{
    let mut held = lock_ledger();
    top_up_cspace(&mut held, self_cspace);
    signal_limits(&mut held);
}

/// memmgr's used `CSpace` slots (`CAP_INFO_CSPACE_USED`) on a system of one
/// CPU, `None` on a larger one. With one CPU the main thread is memmgr's only
/// receive thread ([`start_receive_threads`]), so between its receive and
/// its next nothing but its own turn adds a slot; a revocation by another
/// process may remove one. A debug build checks with it that a turn served
/// under a shared hold of G alone takes no slot ([`Answer::next_request`]).
#[cfg(debug_assertions)]
fn sole_receiver_cspace_used(self_cspace: u64) -> Option<u64>
{
    let cpus = syscall::system_info(syscall_abi::SystemInfoType::CpuCount as u64).ok()?;
    if cpus != 1
    {
        return None;
    }
    syscall::cap_info(self_cspace, syscall_abi::CAP_INFO_CSPACE_USED).ok()
}

/// Whether memmgr's own `CSpace` `self_cspace` is below the headroom
/// [`hold_cspace_headroom`] keeps. Every grant's split takes a body from the
/// arena as well as a slot, and the arena draws whole pages from the same
/// growth budget, so a page of it is held beyond the slots
/// (`syscall_abi::cspace_topup_pages`).
fn cspace_short(self_cspace: u64) -> bool
{
    let budget = syscall::cap_info(self_cspace, syscall_abi::CAP_INFO_CSPACE_BUDGET).unwrap_or(0);
    syscall_abi::cspace_topup_pages(cspace_headroom(self_cspace), budget, cspace_low_water()) != 0
}

/// Grow memmgr's own `CSpace` `self_cspace` by a run from its pool
/// ([`hold_cspace_headroom`]).
fn top_up_cspace(l: &mut MemLedger, self_cspace: u64)
{
    let Ok(grant) =
        select(l, CSPACE_TOPUP_PAGES, Fit::Contiguous).or_else(|_| select(l, 1, Fit::Contiguous))
    else
    {
        return;
    };
    let (outer, pages, phys) = grant.entries[0];
    if syscall::cap_create_cspace(outer, self_cspace, u64::from(pages)).is_ok()
    {
        l.add_own_pages(u64::from(pages));
        // The donation holds its own reference on the frame's Memory object;
        // the outer cap's slot is returned.
        let _ = syscall::cap_delete(outer);
    }
    else
    {
        insert_run(
            l,
            FreeRun {
                cap_slot: outer,
                page_count: u64::from(pages),
                phys_base: phys,
            },
        );
    }
}

fn ingest_pool(l: &mut MemLedger, boot: &InitBootstrap)
{
    for i in 0..boot.memory_count
    {
        let cap_slot = boot.memory_base.saturating_add(i);
        // Every RAM Memory cap memmgr ingests from init MUST carry the full
        // pool-frame rights ([`POOL_FRAME_RIGHTS`]: WRITE | EXECUTE | RETYPE | PHYS).
        // The kernel stamps these on usable RAM at Phase-7 mint
        // (`core/kernel/src/cap/mod.rs`), and init's `finalize_memmgr` moves
        // each cap into memmgr's CSpace (`cap_move`), which keeps its rights
        // and leaves memmgr's slot the only one naming it. If the
        // first cap lacks them, memmgr cannot derive the writable/executable
        // inner a consumer needs (nor retype on its behalf) and the pool
        // contract is broken — fail fast at boot rather than surface as an
        // intermittent consumer fault. The kernel mints them as a uniform
        // batch, so the first is sufficient.
        let Some(run) = pool_run_of(cap_slot)
        else
        {
            assert!(
                i != 0,
                "memmgr: first bootstrap Memory cap missing pool-frame rights"
            );
            continue;
        };
        // Ownership is taken on ingest — count on ownership, place
        // best-effort (mirrors `handle_donate_memory_caps`).
        pool_total_add(run.page_count);
        insert_run(l, run);
    }
}

/// Record each in-use bootstrap arena as a backing frame against the owning
/// service's process record so the arena's pages count toward `pool_total`.
/// The arenas are retype-pinned and offset-mapped for the immortal service's
/// life — memmgr never allocates from or frees them; this is pure accounting.
/// The owner records (procmgr, memmgr-self, init-self) must already exist.
/// Frames carry [`FRAME_VA_UNMAPPED`]: memmgr did not map them, and they sit
/// on the record's frame list, which no `UNREGISTER_REGION` touches.
fn ingest_in_use(l: &mut MemLedger, boot: &InitBootstrap)
{
    for entry in boot.in_use.iter().take(boot.in_use_count)
    {
        let badge = match entry.kind
        {
            ipc::memmgr_bootstrap::IN_USE_KIND_MEMMGR => MEMMGR_SELF_BADGE,
            ipc::memmgr_bootstrap::IN_USE_KIND_PROCMGR => boot.procmgr_badge,
            ipc::memmgr_bootstrap::IN_USE_KIND_INIT => INIT_SELF_BADGE,
            _ => continue,
        };
        // Owned on ingest — count on ownership; the per-process record is
        // best-effort tracking (these arenas are immortal, never reclaimed), so
        // a record miss must not under-count `pool_total`.
        pool_total_add(u64::from(entry.page_count));
        if let Some(rec) = l.find(badge)
            && ensure_slots(l, 1)
        {
            let _ = l.push_frame(
                rec,
                FrameDesc {
                    cap_slot: entry.cap_slot,
                    page_count: entry.page_count,
                    phys_base: entry.phys_base,
                    va: FRAME_VA_UNMAPPED,
                    region_id: NO_REGION_ID,
                    charge: NODE_NULL,
                    window: OWN_CAP,
                },
            );
        }
    }
}

/// Insert the boot-time records: procmgr's (so `REQUEST_MEMORY_CAPS` against
/// procmgr's badged SEND succeeds — procmgr's own std heap-bootstrap is the
/// first IPC memmgr serves), and the memmgr-self and init-self records that
/// hold the bootstrap arenas. procmgr and memmgr never die; init exits at reap
/// but its arena stays parked, so none of these records is ever reclaimed.
/// Each takes a top-level reserve budget node with no max: they are the core
/// the system reserve is kept for (services/memmgr/docs/memory-pool.md
/// § Distribution policy).
fn insert_boot_records(l: &mut MemLedger, procmgr_badge: u64) -> bool
{
    [procmgr_badge, MEMMGR_SELF_BADGE, INIT_SELF_BADGE]
        .into_iter()
        .all(|badge| {
            ensure_index(l);
            ensure_slots(l, PROCESS_SLOTS) && l.insert_process(badge, NodeSpec::TOP_RESERVE).is_ok()
        })
}

/// Delete every cap in `caps` from memmgr's `CSpace`.
fn delete_caps(caps: &[u64])
{
    for &slot in caps
    {
        let _ = syscall::cap_delete(slot);
    }
}

/// Number of attached caps, counted from `caps[0]`, that the contract of the
/// label `opcode` hands to its handler (`services/memmgr/docs/ipc-interface.md`
/// § Capability Transfer): every cap for `DONATE_MEMORY_CAPS`,
/// `CAPTURE_CHUNKS` and `OBJECT_READ`, the first two for
/// `NODE_REGISTER_LIMIT`, `SWAP_REGISTER` and `MARK_CHECKPOINT`, the first
/// for `REQUEST_MEMORY_CAPS`, `DELEGATE_ASPACE`, `REGISTER_PRESSURE`,
/// `REGISTER_PROCESS`, `SWAP_TAKE`, `SWAP_RESTORE`, `ATTACH_OBJECT`,
/// `REGISTER_DONATION_END` and `FILL_REGION`, none for any other label.
/// [`dispatch`] deletes the rest.
fn contract_cap_count(opcode: u64, attached: usize) -> usize
{
    match opcode
    {
        memmgr_labels::DONATE_MEMORY_CAPS
        | memmgr_labels::CAPTURE_CHUNKS
        | memmgr_labels::OBJECT_READ => attached,
        memmgr_labels::REQUEST_MEMORY_CAPS
        | memmgr_labels::DELEGATE_ASPACE
        | memmgr_labels::REGISTER_PRESSURE
        | memmgr_labels::REGISTER_PROCESS
        | memmgr_labels::SWAP_TAKE
        | memmgr_labels::SWAP_RESTORE
        | memmgr_labels::ATTACH_OBJECT
        | memmgr_labels::REGISTER_DONATION_END
        | memmgr_labels::FILL_REGION => attached.min(1),
        memmgr_labels::NODE_REGISTER_LIMIT
        | memmgr_labels::SWAP_REGISTER
        | memmgr_labels::MARK_CHECKPOINT => attached.min(2),
        _ => 0,
    }
}

fn dispatch(held: &mut Held, req: &IpcMessage, answer: &mut Answer, boot: &InitBootstrap)
{
    // Every cap a message carries has landed in memmgr's CSpace. Delete each
    // one the label's contract does not hand to its handler before the
    // handler runs, so no client can grow memmgr's CSpace by attaching caps
    // until its receive threads wedge, and so no handler can delete a slot that
    // was freed here and reused since. Handlers see only the caps their
    // contract keeps.
    let attached = req.caps();

    // The kernel-synthesized fault IPC carries the full `FAULT_LABEL` sentinel
    // (`u64::MAX - 1`), which would alias other opcodes under the `& 0xFFFF`
    // mask below; match it on the full label first. A kernel delivery carries
    // no caps; a client's forged one may.
    if req.label == syscall_abi::FAULT_LABEL
    {
        delete_caps(attached);
        handle_fault(held, req, answer);
        return;
    }
    let opcode = req.label & 0xFFFF;
    let (kept, stray) = attached.split_at(contract_cap_count(opcode, attached.len()));
    delete_caps(stray);
    // A node handle is served the node labels its rights name and nothing
    // else, an object handle the object label (`OBJECT_RELEASE`) and nothing
    // else, a client badge carrying the swap authority the swap labels, one
    // carrying the pool-status right `QUERY_POOL_STATUS`, and every client
    // badge everything else
    // (services/memmgr/docs/ipc-interface.md § Node Handles, § Object Handles,
    // § Badge Discipline).
    if !memmgr_labels::served_on(opcode, req.badge)
    {
        delete_caps(kept);
        answer.set_status(memmgr_errors::UNAUTHORIZED);
        return;
    }
    route(held, opcode, req, kept, answer, boot);
}

/// Hand a budget-node request to its label's handler, with the caps its
/// contract keeps ([`route`]).
fn route_node(
    l: &mut MemLedger,
    opcode: u64,
    req: &IpcMessage,
    kept: &[u64],
    answer: &mut Answer,
    service_ep: u64,
)
{
    match opcode
    {
        memmgr_labels::NODE_SET_MAX =>
        {
            handle_node_set_max(l, req, answer);
        }
        memmgr_labels::NODE_CREATE | memmgr_labels::CREATE_SUB_NODE =>
        {
            handle_create_sub_node(l, req, answer, service_ep);
        }
        memmgr_labels::NODE_QUERY_USAGE =>
        {
            handle_node_query_usage(l, req, answer);
        }
        memmgr_labels::NODE_REGISTER_LIMIT =>
        {
            handle_node_register_limit(l, req, kept, answer, service_ep);
        }
        memmgr_labels::NODE_RELEASE =>
        {
            handle_node_release(l, req, answer);
        }
        memmgr_labels::NODE_SET_RECLAIM =>
        {
            handle_node_set_reclaim(l, req, answer);
        }
        memmgr_labels::NODE_CHARGE_HANDLE =>
        {
            handle_node_charge_handle(l, req, answer, service_ep);
        }
        _ =>
        {
            answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        }
    }
}

/// Hand a request a client sent to its label's handler, with the caps its
/// contract keeps ([`dispatch`]).
fn route(
    held: &mut Held,
    opcode: u64,
    req: &IpcMessage,
    kept: &[u64],
    answer: &mut Answer,
    boot: &InitBootstrap,
)
{
    match opcode
    {
        memmgr_labels::REQUEST_MEMORY_CAPS =>
        {
            handle_request_memory_caps(held, req, kept, answer, boot.service_ep);
        }
        memmgr_labels::RELEASE_MEMORY_CAPS =>
        {
            handle_release_memory_caps(held, req, answer);
        }
        memmgr_labels::REGISTER_PROCESS =>
        {
            handle_register_process(held, req, kept, answer, boot.service_ep, boot.procmgr_badge);
        }
        memmgr_labels::PROCESS_DIED =>
        {
            handle_process_died(held, req, answer, boot.procmgr_badge);
        }
        memmgr_labels::DONATE_MEMORY_CAPS =>
        {
            handle_donate_memory_caps(held, req.badge, kept, answer, boot.procmgr_badge);
        }
        memmgr_labels::QUERY_POOL_STATUS =>
        {
            handle_query_pool_status(held, answer, boot);
        }
        memmgr_labels::QUERY_PRESSURE =>
        {
            handle_query_pressure(held, answer);
        }
        memmgr_labels::REGISTER_REGION =>
        {
            handle_register_region(held, req, answer);
        }
        memmgr_labels::UNREGISTER_REGION =>
        {
            handle_unregister_region(held, req, answer);
        }
        memmgr_labels::DELEGATE_ASPACE =>
        {
            handle_delegate_aspace(held, req, kept, answer, boot.procmgr_badge);
        }
        memmgr_labels::QUERY_MEMORY_USAGE =>
        {
            handle_query_memory_usage(held, req, answer);
        }
        memmgr_labels::REGISTER_PRESSURE =>
        {
            handle_register_pressure(held, req, kept, answer);
        }
        memmgr_labels::EXTEND_REGION =>
        {
            handle_extend_region(held, req, answer);
        }
        memmgr_labels::SHRINK_REGION =>
        {
            handle_shrink_region(held, req, answer);
        }
        memmgr_labels::DISCARD_RANGE =>
        {
            handle_discard_range(held, req, answer);
        }
        memmgr_labels::MAKE_RESIDENT
        | memmgr_labels::MAKE_PRIVATE
        | memmgr_labels::CAPTURE_CHUNKS
        | memmgr_labels::MARK_CHECKPOINT
        | memmgr_labels::MARK_NO_LEND
        | memmgr_labels::QUERY_RESIDENCY =>
        {
            route_procmgr(held, opcode, req, kept, answer, boot);
        }
        memmgr_labels::NODE_SET_MAX..=memmgr_labels::NODE_RELEASE
        | memmgr_labels::CREATE_SUB_NODE
        | memmgr_labels::NODE_SET_RECLAIM
        | memmgr_labels::NODE_CHARGE_HANDLE =>
        {
            route_node(held, opcode, req, kept, answer, boot.service_ep);
        }
        memmgr_labels::REGISTER_DONATION_END =>
        {
            handle_register_donation_end(held, req, kept, answer);
        }
        memmgr_labels::SWAP_REGISTER..=memmgr_labels::SWAP_WANTED =>
        {
            disk::route(held, opcode, req, kept, answer, boot.service_ep);
        }
        memmgr_labels::SEAL_OBJECT..=memmgr_labels::OBJECT_RELEASE
        | memmgr_labels::OBJECT_READ
        | memmgr_labels::FILL_REGION =>
        {
            route_object(held, opcode, req, kept, answer, boot.service_ep);
        }
        _ =>
        {
            answer.set_status(memmgr_errors::INVALID_ARGUMENT);
        }
    }
}

/// Hand a request of a label only procmgr's badge may send (`MAKE_RESIDENT`,
/// `MAKE_PRIVATE`, `CAPTURE_CHUNKS`, `MARK_CHECKPOINT`, `MARK_NO_LEND`,
/// `QUERY_RESIDENCY`) to its handler, which checks the badge.
fn route_procmgr(
    held: &mut Held,
    opcode: u64,
    req: &IpcMessage,
    kept: &[u64],
    answer: &mut Answer,
    boot: &InitBootstrap,
)
{
    let procmgr_badge = boot.procmgr_badge;
    match opcode
    {
        memmgr_labels::MAKE_RESIDENT => handle_make_resident(held, req, answer, procmgr_badge),
        memmgr_labels::MAKE_PRIVATE => handle_make_private(held, req, answer, procmgr_badge),
        memmgr_labels::MARK_NO_LEND => handle_mark_no_lend(held, req, answer, procmgr_badge),
        memmgr_labels::QUERY_RESIDENCY =>
        {
            handle_query_residency(held, req, answer, procmgr_badge);
        }
        memmgr_labels::MARK_CHECKPOINT =>
        {
            object::handle_mark_checkpoint(held, req, kept, answer, procmgr_badge, boot.service_ep);
        }
        _ =>
        {
            capture::handle_capture_chunks(held, req, kept, answer, procmgr_badge, boot.service_ep);
        }
    }
}

fn main(startup: &StartupInfo, sched_control: u64) -> !
{
    // SAFETY: init maps `startup.ipc_buffer` as memmgr's own IPC page
    // (`place_stack_and_ipc`), apart from its image and stack; memmgr reaches
    // it only through the raw pointer below, holding no reference across an
    // IPC syscall.
    if unsafe { syscall::ipc_buffer_set(startup.ipc_buffer as u64) }.is_err()
    {
        syscall::thread_exit();
    }

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "IPC buffer is page-aligned and registered"
    )]
    let ipc_buf = startup.ipc_buffer.cast::<u64>();

    let Some(boot) = bootstrap_from_init(
        startup.creator_endpoint,
        startup.self_aspace,
        startup.self_cspace,
        ipc_buf,
    )
    else
    {
        syscall::thread_exit();
    };

    // The main thread is CPU 0's receive thread; each other CPU gets its own
    // (services/memmgr/docs/memory-pool.md § Receive threads). It moves there
    // before its first hold of G, so every hold is timed on one CPU
    // ([`hold_ticks`]): a running thread leaves its CPU for the one its
    // affinity names at its next schedule, which the yield makes now.
    let _ = syscall::thread_set_affinity(startup.self_thread, 0);
    let _ = syscall::thread_yield();

    // G's reader slots, one for each receive thread to start, before the
    // first hold of G.
    install_readers(
        syscall::system_info(syscall_abi::SystemInfoType::CpuCount as u64).unwrap_or(1),
    );

    // The ledger maps arena and index pages into memmgr's own AS; record the
    // cap and draw the arena base before the first run is ingested (whose
    // insert carves the first arena page).
    ledger_init(startup.self_aspace);
    // The disk tier's per-boot key, drawn before any request can use it.
    disk::init();

    // The main thread holds G through the rest of startup, whose length the
    // pool's size sets and no run limit bounds: no other receive thread runs
    // until it ends, at the start of the first ([`start_receive_threads`]).
    let mut held = lock_ledger();
    let l: &mut MemLedger = &mut held;
    ingest_pool(l, &boot);

    // The procmgr_badge cap doubles as the auth gate for the procmgr-only
    // labels (`REGISTER_PROCESS`, `PROCESS_DIED`, `DONATE_MEMORY_CAPS`,
    // `DELEGATE_ASPACE`); each code path still checks the message badge
    // against `boot.procmgr_badge` independently of the record.
    if !insert_boot_records(l, boot.procmgr_badge)
    {
        // No RAM for the boot records — fatal; refuse to enter dispatch.
        syscall::thread_exit();
    }
    ingest_in_use(l, &boot);

    // The compression worker, at the fair class's top under memmgr's own
    // `SchedControl` cap. Without it memmgr evicts nothing and serves as
    // before (services/memmgr/docs/memory-pool.md § Eviction).
    let _ = evict::start_worker(l, startup.self_cspace, sched_control);

    // The other receive threads read the bootstrap from `BOOT`, set before
    // any of them starts. A
    // receive thread with no chunk buffer could restore no chunk: memmgr
    // refuses to serve without the main thread's, as without its boot records.
    let Some(space) = map_chunk_space(l, 0)
    else
    {
        syscall::thread_exit();
    };
    let _ = BOOT.set(boot);
    start_receive_threads(&mut held, startup.self_cspace, sched_control);
    drop(held);
    let Some(boot) = BOOT.get()
    else
    {
        syscall::thread_exit();
    };
    // From here every stretch of the main thread between two blocking
    // syscalls is bounded ([`RUN_LIMIT_TICKS`]); the ingest above is not, and
    // runs before. A refused limit leaves the thread serving without one,
    // which only an invalid cap of memmgr's own makes.
    let _ = set_run_limit(startup.self_thread, sched_control);
    serve(evict::RECLAIM_WAIT_MS, 0, ipc_buf, space, boot)
}

/// The bootstrap init handed memmgr, which every receive thread reads: set by
/// the main thread once, before the other receive threads start.
static BOOT: Once<InitBootstrap> = Once::new();

/// Receive threads serving memmgr's endpoint, the main thread included: each
/// thread to start counted before the first starts, less each that fails to
/// ([`start_receive_threads`]), so every turn reads the final count; read for
/// the `CSpace` mark ([`cspace_low_water`]) and the cache bound
/// ([`refill_due`]).
static RECEIVE_THREADS: AtomicU64 = AtomicU64::new(1);

/// Start a receive thread for each CPU but CPU 0, whose is the main thread,
/// each made under `held`, in a section of its own
/// ([`make_receive_thread`]), and started with G released
/// ([`release_for`]) (services/memmgr/docs/memory-pool.md § Receive
/// threads). The first release ends the main thread's startup hold, so no
/// thread under the run limit waits on that hold, which the limit does not
/// bound; a started thread waits on G only for sections a turn's bounds
/// hold, another thread's turn or the making of one thread. A CPU whose
/// thread cannot be started is served by the others: every thread receives
/// on the one endpoint.
fn start_receive_threads(held: &mut Held, self_cspace: u64, sched: u64)
{
    let cpus = syscall::system_info(syscall_abi::SystemInfoType::CpuCount as u64).unwrap_or(1);
    let Ok(thread_bytes) =
        syscall::system_info(syscall_abi::SystemInfoType::ThreadRetypeBytes as u64)
    else
    {
        return;
    };
    let Ok(thread_pages) = u32::try_from(thread_bytes.div_ceil(PAGE_SIZE))
    else
    {
        return;
    };
    let threads = cpus.min(THREAD_SLOTS);
    RECEIVE_THREADS.store(threads.max(1), Ordering::Relaxed);
    for cpu in 1..threads
    {
        let started = make_receive_thread(held, self_cspace, sched, cpu, thread_pages)
            .is_some_and(|thread| release_for(held, || syscall::thread_start(thread).is_ok()));
        if !started
        {
            RECEIVE_THREADS.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Make the receive thread of CPU `cpu`, below the zone's slot count, in
/// its slot of the receive-thread zone ([`THREAD_ZONE_VA`]): a run of
/// `thread_pages` pages from the pool retyped into the thread, at
/// `ipc::sched_policy::MEMMGR_PRIORITY` under memmgr's `SchedControl` cap
/// `sched`, hard-affine to the CPU, a run mapped as its stack and its IPC
/// buffer page, and a run mapped as its chunk buffer, with its chunk window's
/// page tables made ([`map_chunk_space`]).
/// The runs leave the pool for good and stay in `pool_total` as memmgr's
/// metadata. The thread runs under [`RUN_LIMIT_TICKS`] from its start, and
/// has no fault handler: its fault, its run limit's included, like any exit
/// of a receive thread, ends memmgr. Returns the thread, configured and not
/// started; `None` when it cannot be made.
fn make_receive_thread(
    l: &mut MemLedger,
    self_cspace: u64,
    sched: u64,
    cpu: u64,
    thread_pages: u32,
) -> Option<u64>
{
    let cpu_id = u32::try_from(cpu).ok()?;
    let slot = THREAD_ZONE_VA.saturating_add(cpu.saturating_mul(THREAD_SLOT_PAGES * PAGE_SIZE));
    let stack = slot.saturating_add(PAGE_SIZE);
    let top = stack.saturating_add(RECEIVE_STACK_PAGES * PAGE_SIZE);
    let ipc_page = slot.saturating_add(IPC_PAGE_OFFSET * PAGE_SIZE);
    let grant = u32::try_from(RECEIVE_RUN_PAGES)
        .map_err(|_| memmgr_errors::QUOTA)
        .and_then(|pages| select(l, pages, Fit::Contiguous))
        .ok()?;
    let (run, run_pages, phys) = grant.entries[0];
    // SAFETY: the stack and the IPC page lie in CPU `cpu`'s slot of the
    // receive-thread zone, which nothing maps before this thread's start.
    let mapped = unsafe { map_self(l, run, stack, 0, RECEIVE_STACK_PAGES) }.is_ok()
        && unsafe { map_self(l, run, ipc_page, RECEIVE_STACK_PAGES, 1) }.is_ok();
    if !mapped
    {
        // SAFETY: as above; the slot holds nothing memmgr runs on yet.
        let _ = unsafe { syscall::mem_unmap(self_aspace(), stack, RECEIVE_STACK_PAGES) };
        return_taken(l, run, run_pages, phys);
        return None;
    }
    l.add_own_pages(u64::from(run_pages));
    map_chunk_space(l, cpu)?;
    if cspace_short(self_cspace)
    {
        top_up_cspace(l, self_cspace);
    }
    let grant = select(l, thread_pages, Fit::Contiguous).ok()?;
    let (outer, taken, phys) = grant.entries[0];
    let Ok(thread) = syscall::cap_create_thread(
        outer,
        self_aspace(),
        self_cspace,
        sched,
        ipc::sched_policy::MEMMGR_PRIORITY,
    )
    else
    {
        return_taken(l, outer, taken, phys);
        return None;
    };
    // The thread holds its own reference on the run, which leaves the pool.
    l.add_own_pages(u64::from(taken));
    let _ = syscall::cap_delete(outer);
    // An offline CPU is refused: its thread is never started.
    if syscall::thread_set_affinity(thread, cpu_id).is_err()
    {
        let _ = syscall::cap_delete(thread);
        return None;
    }
    // SAFETY: `receive_entry` is an `extern "C" fn(u64) -> !` that never
    // returns; `top` tops the stack mapped above, which nothing else uses; no
    // TLS block is set, and memmgr reads none.
    let configured = unsafe {
        syscall::thread_configure(thread, receive_entry as *const () as u64, top, ipc_page)
    };
    (configured.is_ok() && set_run_limit(thread, sched)).then_some(thread)
}

/// The timer ticks a memmgr thread may run between two syscalls that reset
/// its count, every syscall that can block and `SYS_THREAD_YIELD`, before the
/// kernel faults it (core/kernel/docs/scheduler.md § Run Limit): 5000 ticks of
/// 1 ms, 5 s. memmgr binds no handler for the fault, so the thread ends, and
/// its end is memmgr's death, which powers the system off
/// (docs/supervision.md § Core Set and System Death): a thread that loops
/// without end, or spins on a lock no one will release, ends the system
/// instead of hanging every process that faults. A thread spinning on G or a
/// stripe counts its spin, so a hold of either must end well within the limit
/// (services/memmgr/docs/memory-pool.md § Concurrency, Run limit).
pub(crate) const RUN_LIMIT_TICKS: u32 = 5000;

/// Put `thread` under [`RUN_LIMIT_TICKS`], with memmgr's `SchedControl` cap
/// `sched`. `false` when the kernel refuses the caps.
pub(crate) fn set_run_limit(thread: u64, sched: u64) -> bool
{
    syscall::thread_set_run_limit(thread, sched, RUN_LIMIT_TICKS).is_ok()
}

/// Map CPU `cpu`'s chunk buffer, in its slot of the receive-thread zone
/// ([`THREAD_ZONE_VA`]), from a contiguous run of the pool, which leaves the
/// pool for good as memmgr's metadata, and make the page tables of its chunk
/// window (`chunk_space::prepare_window`), and return the two as the
/// thread's chunk space. Made when the thread starts, while the pool is full,
/// never later: a restore needs them most under memory pressure, where a map
/// or a page table's funding would be likeliest to fail. `None` when no run
/// or no map is to be had.
fn map_chunk_space(l: &mut MemLedger, cpu: u64) -> Option<ChunkSpace>
{
    let va = THREAD_ZONE_VA
        .saturating_add(cpu.saturating_mul(THREAD_SLOT_PAGES * PAGE_SIZE))
        .saturating_add(CHUNK_BUF_OFFSET * PAGE_SIZE);
    let grant = select(l, DEMAND_CHUNK_PAGES, Fit::Contiguous).ok()?;
    let (run, run_pages, phys) = grant.entries[0];
    // SAFETY: the buffer lies in CPU `cpu`'s slot of the receive-thread zone,
    // which nothing maps before its thread starts.
    if unsafe { map_self(l, run, va, 0, CHUNK_BUF_PAGES) }.is_err()
    {
        return_taken(l, run, run_pages, phys);
        return None;
    }
    let Some(window) = chunk_space::prepare_window(l, run, cpu)
    else
    {
        // SAFETY: as above; the slot holds nothing memmgr runs on yet.
        let _ = unsafe { syscall::mem_unmap(self_aspace(), va, CHUNK_BUF_PAGES) };
        return_taken(l, run, run_pages, phys);
        return None;
    };
    l.add_own_pages(u64::from(run_pages));
    // SAFETY: the buffer is mapped read-write in CPU `cpu`'s slot, and the
    // window's page tables are made with nothing mapped there; only the
    // thread of that CPU reaches either, through the space it is handed or
    // makes again from its slot (`receive_entry`).
    Some(unsafe { ChunkSpace::new(va as *mut ChunkBuf, window) })
}

/// A cache of free demand-chunk runs for the calling receive thread
/// (services/memmgr/docs/memory-pool.md § Per-CPU caches), made when the
/// thread starts to serve; [`NODE_NULL`] when the arena has no slot for
/// it, and the thread's faults then take every run from the pool.
fn add_cache() -> NodeIdx
{
    let mut held = lock_ledger();
    let l: &mut MemLedger = &mut held;
    if !ensure_slots(l, 1)
    {
        return NODE_NULL;
    }
    l.pool.add_cache(&mut l.arena).unwrap_or(NODE_NULL)
}

/// Refill this thread's cache of free demand-chunk runs when a refill is due
/// at `fill` ([`refill_due`]) (services/memmgr/docs/memory-pool.md § Per-CPU
/// caches): the reply goes
/// first, alone ([`Answer::flush`]), and the level is read again past it;
/// under G one run of the cache's room,
/// of no more pages than leave the level NORMAL (`MemLedger::normal_room`),
/// leaves the pool, counted as cached, and so free but out of what every
/// admission and draw reads, since no selection reaches it; G is released
/// for its splits into chunk runs; under G again they are filed on the
/// cache, and what a drain since, a refused split or a full arena leaves
/// goes back to the pool.
fn refill_cache(held: &mut Held, answer: &mut Answer, fill: CacheFill)
{
    let cache = answer.cache;
    let Some(bound) = refill_due(held, cache, fill)
    else
    {
        return;
    };
    answer.flush(held);
    held.set_kind(HoldKind::Refill);
    // The flush released G: another thread may have moved the level off
    // NORMAL and drained the caches since.
    if current_pressure() != PressureLevel::Normal
    {
        return;
    }
    let l: &mut MemLedger = held;
    let room = l.normal_room(pool_total_pages());
    let Some(refill) =
        l.pool
            .begin_refill(&mut l.arena, cache, bound, fill, room, &answer.order, split)
    else
    {
        return;
    };
    let mut runs = release_for(held, || refill.split(split));
    let l: &mut MemLedger = held;
    l.pool.end_refill(&mut l.arena, cache, bound, &mut runs);
    // Runs no slot took are filed once the arena grows.
    while let Some(run) = runs.pop()
    {
        insert_run(l, run);
    }
}

/// The bound of the cache of free demand-chunk runs `cache`
/// (`free_pool::cache_bound`) when a refill of it is due
/// ([`refill_cache`]): it holds `fill`'s mark or fewer (`CacheFill::mark`),
/// fewer than half its bound on the fault path and fewer than its bound on a
/// request turn, and the pool is at NORMAL. Read under either hold of G,
/// since only its own thread takes from or refills the cache.
fn refill_due(l: &MemLedger, cache: NodeIdx, fill: CacheFill) -> Option<u32>
{
    if cache == NODE_NULL || current_pressure() != PressureLevel::Normal
    {
        return None;
    }
    let bound = free_pool::cache_bound(pool_total_pages(), RECEIVE_THREADS.load(Ordering::Relaxed));
    (bound != 0 && l.pool.cache_len(&l.arena, cache) <= fill.mark(bound)).then_some(bound)
}

/// Refill this thread's cache of free arena slots when it holds fewer than
/// `fill`'s slots (`CacheFill::slots`), [`SLOT_CACHE_MARK`] on the fault and
/// grant paths and [`SLOT_CACHE_SLOTS`] on another request's turn
/// (services/memmgr/docs/memory-pool.md § Metadata Arena): the cache takes
/// free slots outside the arena's reserve (`free_pool::Arena::fill_cache`).
/// Another request's turn also leaves `CacheFill::arena_headroom` slots free
/// beside the cache, those the next grant checks for. At NORMAL, when too few
/// are free, the arena grows first ([`ensure_slots`]), after the reply goes
/// alone ([`Answer::flush`]); at any other level the cache takes only the
/// slots already free, so the pages a growth takes stay with the pool.
fn refill_slots(held: &mut Held, answer: &mut Answer, fill: CacheFill)
{
    let have = answer.slots.len();
    let want = if have < fill.slots()
    {
        SLOT_CACHE_SLOTS.saturating_sub(have)
    }
    else
    {
        0
    };
    // The slots the arena keeps free beside the cache: on the turn of a
    // request other than a fault or a grant, those the next grant checks
    // for, so its growth is paid there.
    let need = want.saturating_add(fill.arena_headroom());
    if need == 0
    {
        return;
    }
    if held.arena.available() < need && current_pressure() == PressureLevel::Normal
    {
        answer.flush(held);
        // The flush released G: another thread may have moved the level off
        // NORMAL since. A failed growth leaves the slots already free, which
        // the cache still takes.
        if current_pressure() == PressureLevel::Normal
        {
            let _ = ensure_slots(held, need);
        }
    }
    if want != 0
    {
        held.arena.fill_cache(&mut answer.slots);
    }
}

/// A receive thread other than the main one: register its IPC buffer page,
/// `ipc_page`, and serve, with the chunk buffer of its slot and the chunk
/// window of its CPU.
extern "C" fn receive_entry(ipc_page: u64) -> !
{
    // SAFETY: `ipc_page` is this thread's IPC buffer page, mapped in its slot
    // of the receive-thread zone for it alone (`make_receive_thread`).
    if unsafe { syscall::ipc_buffer_set(ipc_page) }.is_err()
    {
        syscall::thread_exit();
    }
    let Some(boot) = BOOT.get()
    else
    {
        syscall::thread_exit();
    };
    // The slot's chunk buffer lies past the IPC page and a guard page; the
    // slot's index is the thread's CPU, whose chunk window it uses.
    let chunk_buf = ipc_page.saturating_add((CHUNK_BUF_OFFSET - IPC_PAGE_OFFSET) * PAGE_SIZE);
    let cpu = ipc_page
        .saturating_sub(THREAD_ZONE_VA + IPC_PAGE_OFFSET * PAGE_SIZE)
        .checked_div(THREAD_SLOT_PAGES * PAGE_SIZE)
        .unwrap_or(0);
    // SAFETY: `make_receive_thread` mapped the buffer read-write in this
    // thread's slot and made the page tables of its CPU's chunk window before
    // the thread was started (`map_chunk_space`); only this thread reaches
    // either.
    let space = unsafe { ChunkSpace::new(chunk_buf as *mut ChunkBuf, chunk_space::window_va(cpu)) };
    serve(0, cpu, ipc_page as *mut u64, space, boot)
}

/// The receive loop of CPU `cpu`'s thread (services/memmgr/docs/memory-pool.md
/// § Receive loop), whose cache refills from its CPU's node first
/// ([`node_order`]): a turn runs from one receive's return to the next
/// receive, its request's handling, if any, under its stripe and G, then the
/// tail under G, whose steps each send the reply first, alone, when they have
/// work to do; a reply still set rides the next receive. A demand fault is
/// served with G held shared first ([`shared_fault`]), marking the CPU's
/// reader slot ([`reader_slot`]); when that serves it and its tail has no work to do, the turn
/// takes no exclusive hold. The first turn has no receive before it. While
/// eviction runs, a receive waits `reclaim_wait_ms` milliseconds at most, so
/// completions drain and the clock runs with no message arriving: the main
/// thread's (`evict::RECLAIM_WAIT_MS`); every other thread's is `0` and its
/// receive waits without bound. A thread whose turn left the retire step
/// work ([`retire_step`]) or a pressure pass running ([`signal_pressure`])
/// waits `evict::RECLAIM_WAIT_MS` at most, whichever it is, so retirement
/// and the pass go on with no message arriving.
fn serve(
    reclaim_wait_ms: u64,
    cpu: u64,
    ipc_buf: *mut u64,
    space: ChunkSpace,
    boot: &'static InitBootstrap,
) -> !
{
    // memmgr has no log channel; on persistent recv failure its signals are
    // the kernel's rate-limited pre-allocate diagnostic and the loud
    // EXIT_RECV_WEDGE death itself.
    let mut guard = ipc::recv_guard::RecvGuard::new(|_, _| {});
    // SAFETY: ipc_buf is this thread's registered IPC buffer page, and the
    // answer stays on this thread, the only one that sends through it.
    let mut answer = unsafe { Answer::new(boot.service_ep, ipc_buf, space) };
    answer.cache = add_cache();
    answer.order = node_order(cpu);
    let slot = reader_slot(cpu);
    // The request buffer every receive reads into, valid while `has_req`.
    let mut req = IpcMessage::new(0);
    let mut has_req = false;
    let mut received = false;
    loop
    {
        // The stripe of the process the request acts for, before G.
        answer.stripe = has_req.then(|| STRIPES.lock(stripe_key(&req, boot.procmgr_badge)));
        answer.found = None;
        let shared = if has_req
        {
            shared_fault(&req, &mut answer, slot)
        }
        else
        {
            SharedFault::Escalate
        };
        let held = match shared
        {
            SharedFault::Served { tail: false } => None,
            shared @ (SharedFault::Escalate
            | SharedFault::Served { tail: true }
            | SharedFault::Unplaced(..)) =>
            {
                let turn = match (has_req, received)
                {
                    (true, _) => Turn::Request(&req),
                    (false, true) => Turn::Empty,
                    (false, false) => Turn::Unreceived,
                };
                Some(exclusive_turn(shared, turn, &mut answer, boot))
            }
        };
        // The clock's state, the retire step's and the pressure pass's are
        // read under an exclusive hold alone; a turn that took none ran at
        // NORMAL, where the clock stops, and found no retire work and no
        // pressure pass in its tail check. The thread whose turn left retire
        // work or a pressure pass running bounds its own receive, whichever it
        // is, so the work goes on with no message arriving.
        let wait = if held
            .as_ref()
            .is_some_and(|held| held.retire_due() || held.pressure_due())
        {
            evict::RECLAIM_WAIT_MS
        }
        else if evict::in_flight() || (held.is_some() && evict::clocking())
        {
            reclaim_wait_ms
        }
        else
        {
            0
        };
        let got = answer.next_request(held, wait, &mut req, boot.self_cspace);
        received = true;
        has_req = match got
        {
            Ok(()) =>
            {
                guard.on_success();
                true
            }
            // The bounded wait ended with no message: a turn of its own.
            Err(e) if wait != 0 && e == SyscallError::WouldBlock as i64 => false,
            Err(e) =>
            {
                guard.on_failure(e);
                received = false;
                false
            }
        };
    }
}

/// What a turn of [`serve`] starts from.
#[derive(Clone, Copy)]
enum Turn<'a>
{
    /// A request received.
    Request(&'a IpcMessage),
    /// A bounded receive ended with no message.
    Empty,
    /// No receive returned: the first turn, or one after a failed receive.
    Unreceived,
}

/// A turn's work under an exclusive hold of G, after its fault's shared
/// section (`shared`, [`shared_fault`]): the request of `turn`, when there
/// is one, dispatched, unless that section served it, or the end of a fault
/// it recorded but did not place ([`place_unplaced`]); then the tail, whose
/// steps each read their own condition again. An unreceived turn's tail
/// skips the retire and eviction steps: it is the pressure step and the
/// refills alone,
/// with the headroom top-up before the retry (`Answer::next_request`).
/// Returns the hold, for the receive.
fn exclusive_turn(
    shared: SharedFault,
    turn: Turn<'_>,
    answer: &mut Answer,
    boot: &InitBootstrap,
) -> Held
{
    let mut held = lock_ledger();
    if let Turn::Request(req) = turn
    {
        match shared
        {
            SharedFault::Escalate => dispatch(&mut held, req, answer, boot),
            // The fault's reply went alone, before this hold.
            SharedFault::Served { .. } => held.set_kind(HoldKind::FaultEnd),
            SharedFault::Unplaced(run, failure) =>
            {
                place_unplaced(&mut held, req, answer, run, failure);
            }
        }
    }
    if !matches!(turn, Turn::Unreceived)
    {
        retire_step(&mut held, answer);
        evict::turn(&mut held, answer);
    }
    signal_pressure(&mut held, answer);
    // After the pressure step, which drains the caches when the level
    // left NORMAL, so a refill starts only at NORMAL. A turn that handled a
    // request other than a fault or a grant holds G exclusively for it anyway
    // and fills both caches, with the arena's headroom for a grant; a fault's
    // turn, a grant's, whose one-chunk grant draws from the run cache, and one
    // that received nothing, whose timing a wait's end sets, refill only a
    // cache below its mark, so faults and grants drawn from full caches take
    // half a run cache's bound before one refills
    // (services/memmgr/docs/memory-pool.md § Per-CPU caches).
    let fill = if matches!(turn, Turn::Request(req) if !draws_from_caches(req))
    {
        CacheFill::Full
    }
    else
    {
        CacheFill::Mark
    };
    refill_cache(&mut held, answer, fill);
    refill_slots(&mut held, answer, fill);
    held
}

/// Whether `req` is a demand fault or a grant (`REQUEST_MEMORY_CAPS`): the
/// requests whose turns draw from the receiving thread's caches, and so
/// refill them only below their marks ([`exclusive_turn`]).
fn draws_from_caches(req: &IpcMessage) -> bool
{
    req.label == syscall_abi::FAULT_LABEL
        || req.label & 0xFFFF == memmgr_labels::REQUEST_MEMORY_CAPS
}

/// The key of the stripe a request takes ([`STRIPES`]): the process it acts
/// for. That is the child a procmgr label names by its memmgr badge in
/// `data[0]` (`PROCESS_DIED`, `DELEGATE_ASPACE`, `MAKE_RESIDENT`,
/// `MAKE_PRIVATE`, `CAPTURE_CHUNKS`, `MARK_NO_LEND`, `QUERY_RESIDENCY`), and the
/// caller's badge otherwise, a fault delivery's, which names the faulting
/// process, included.
fn stripe_key(req: &IpcMessage, procmgr_badge: u64) -> u64
{
    let names_child = req.label != syscall_abi::FAULT_LABEL
        && matches!(
            req.label & 0xFFFF,
            memmgr_labels::PROCESS_DIED
                | memmgr_labels::DELEGATE_ASPACE
                | memmgr_labels::MAKE_RESIDENT
                | memmgr_labels::MAKE_PRIVATE
                | memmgr_labels::CAPTURE_CHUNKS
                | memmgr_labels::MARK_NO_LEND
                | memmgr_labels::QUERY_RESIDENCY
        );
    free_pool::lock::acted_for(req.badge, procmgr_badge, names_child.then(|| req.word(0)))
}
