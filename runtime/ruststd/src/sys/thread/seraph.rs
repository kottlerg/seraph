// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/sys/thread/seraph.rs

//! Thread spawning backed by the Seraph kernel's Thread/Notification primitives.
//! Every spawned thread's stack has `GUARD_PAGES` unmapped pages below it (see
//! `alloc_stack`): a demand-paged process gives each thread a guarded
//! demand-paged stack of at least `os::seraph::DEFAULT_DEMAND_STACK_PAGES`, and
//! a process with no pager a guarded stack mapped at spawn (`MappedGrant`). A
//! stack that cannot be had fails the spawn. Each spawned thread's IPC buffer
//! is a page of its own, mapped at spawn from a dedicated memmgr grant in the
//! reservation arena (`MappedGrant`), never a heap page or a pager page: the
//! kernel's IPC-buffer copies are not restartable, so the page stays mapped
//! while the thread lives. Join synchronises on a
//! Notification cap; the child thread signals just before calling
//! SYS_THREAD_EXIT, and join then reclaims the child's kernel object, caps, and
//! heap/VA resources. A detached handle (dropped without join), or a join whose
//! wait fails for a reason other than `Interrupted`, hands its resources to the
//! in-module `reaper`, which reclaims them once the child's kernel death
//! notification lands (see the `reaper` module).
//!
//! Native ELF TLS is live: `SYS_THREAD_CONFIGURE` accepts `tls_base`, the
//! kernel context switch saves/restores `IA32_FS_BASE` (x86-64) / `tp`
//! (RISC-V), procmgr pre-populates a main-thread TLS block from `PT_TLS`,
//! and `Thread::new` allocates a per-child TLS block here. Target-JSON
//! `has-thread-local: true`, so `#[thread_local]` statics and the
//! `thread_local!` macro both route through native TLS.

#![forbid(unsafe_op_in_unsafe_fn)]

use crate::alloc::{Layout, alloc, dealloc};
use crate::ffi::CStr;
use crate::io;
use crate::num::NonZero;
use crate::thread::ThreadInit;
use crate::time::Duration;

use syscall_abi::{FAULT_CLASS_ALL, PAGE_SIZE, SyscallError, SystemInfoType};

/// The kernel's debit for one Thread retype (`SystemInfoType::ThreadRetypeBytes`),
/// fixed for the boot: the boot CPU's extended-state area sizes it. Queried
/// once and cached; `None` if the query fails.
fn thread_retype_bytes() -> Option<u64> {
    use crate::sync::atomic::{AtomicU64, Ordering};
    // restore: none
    static CACHED: AtomicU64 = AtomicU64::new(0);
    let cached = CACHED.load(Ordering::Relaxed);
    if cached != 0 {
        return Some(cached);
    }
    let bytes = syscall::system_info(SystemInfoType::ThreadRetypeBytes as u64).ok()?;
    CACHED.store(bytes, Ordering::Relaxed);
    Some(bytes)
}

/// Default minimum stack size. Matches the upstream unsupported-PAL value.
/// A default only: `Builder::stack_size` sets a thread's size past it.
pub const DEFAULT_MIN_STACK_SIZE: usize = 64 * 1024;

const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;

/// Pages of a demand chunk, the unit memmgr backs a demand region in
/// (`memmgr_labels::DEMAND_CHUNK_BYTES`).
const DEMAND_CHUNK_PAGES: u64 = ipc::memmgr_labels::DEMAND_CHUNK_BYTES / PAGE_SIZE;

/// Guard pages below every spawned thread's stack: `process_abi`'s
/// `STACK_GUARD_PAGES`, the farthest a store can land below the stack's
/// lowest written byte, so no overflow's first store passes the guard. The
/// guard is reserved but neither registered with a pager nor mapped: a stack
/// overflow faults in this hole, which the pager declines or, in a process
/// with no pager, no handler takes, and the thread — and the whole process,
/// via the address-space death-observer — is killed instead of silently
/// corrupting adjacent memory.
const GUARD_PAGES: u64 = process_abi::STACK_GUARD_PAGES as u64;

/// General-allocation headroom of the process's `CSpace` a spawn keeps: a
/// spawn first tops the `CSpace` up when its headroom is below this plus a
/// page's slots (`CSPACE_SLOTS_PER_PAGE`, which
/// `syscall_abi::cspace_topup_pages` holds for the body arena), or its growth
/// budget below a page. One spawn takes a few slots for good (the Thread cap,
/// its done notification, its IPC buffer's grant, and, in a process with no
/// pager, its stack's grant) and a few more while it runs (the Thread slab,
/// a pool-page refill, a further death queue and its grant, a heap grow's at
/// most `MSG_CAP_SLOTS_MAX` caps), about ten in all, so the mark leaves room
/// for a whole spawn with margin.
const SPAWN_CSPACE_LOW_WATER: u64 = 32;

/// Headroom a spawn's top-up funds. Past the low-water mark, so the next
/// top-up comes only after a few dozen more live threads, not at every
/// spawn.
const SPAWN_CSPACE_TOPUP_SLOTS: u64 = 128;

/// Keep the process's `CSpace` above [`SPAWN_CSPACE_LOW_WATER`] general
/// slots, with a page of growth budget beyond them for its body arena, so a
/// process's live thread count is bound by the RAM memmgr grants rather than
/// by the `CSpace` its creator seeded. The test is the one every low-water
/// hold makes (`std::os::seraph::CSpaceHeadroom`), made by each spawn itself
/// rather than one thread at a time: the mark covers one spawn, so a spawn
/// that ran on while another topped up could find it spent by a burst.
/// Best-effort: a failed top-up leaves the spawn to fail at its own
/// capability allocation if the headroom is truly spent.
fn hold_cspace_headroom(self_cspace: u64) {
    if crate::sys::alloc::seraph::cspace_below_low_water(self_cspace, SPAWN_CSPACE_LOW_WATER) {
        let _ = crate::sys::alloc::seraph::fund_cspace_slot_budget(
            self_cspace,
            SPAWN_CSPACE_TOPUP_SLOTS,
        );
    }
}

/// Per-thread context the entry trampoline pulls off the `arg` slot of
/// `thread_configure`. Owned by the spawning thread until the child takes
/// it over on entry (the child drops it after extracting the pieces).
struct SpawnArgs {
    ipc_buffer_vaddr: u64,
    /// The child's own Thread cap, recorded on entry so a thread it spawns
    /// inherits its fault-handler bindings.
    self_thread_cap: u64,
    init: *mut ThreadInit,
    done_notification: u64,
    /// The thread among the application's live threads, until it ends
    /// (`os::seraph::checkpoint::THREAD`); none for one of the runtime's own.
    held: Option<crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::THREAD }>>,
    /// The spawner's call deadline, under which the thread makes its
    /// registration with procmgr, for one of the runtime's own threads, whose
    /// spawner waits for that registration (`os::seraph::thread::runtime_spawn`);
    /// none for an application's thread, whose spawner does not.
    registration_deadline: Option<crate::time::Instant>,
}

/// The reclaimable resources a spawned thread owns. Moved as a unit between the
/// `Thread` handle (joinable), the reaper registry (detached), and the reclaim
/// path. Has no `Drop` glue — every field is a cap slot, a raw heap pointer, a
/// `Copy` `Layout`, a `StackAlloc` or a `MappedGrant` (which own no `Drop`
/// glue: a reservation, cap slots, and plain integers), or
/// a plain `u64` — so it is freed only via the explicit
/// [`ThreadResources::reclaim`].
struct ThreadResources {
    thread_cap: u64,
    /// Region id of the Thread-retype slab's backing run, as reported by
    /// memmgr at grant. Returned to memmgr's pool in `reclaim`, after the
    /// Thread cap is deleted, so a thread-churn loop holds a bounded
    /// memmgr-pool footprint (#274).
    slab_region_id: u64,
    done_notification: u64,
    stack: StackAlloc,
    /// The thread's IPC buffer: one page, no guard.
    ipc_buf: MappedGrant,
    tls_block: *mut u8,
    tls_layout: Option<Layout>,
}

// SAFETY: the raw pointer is an owned pointer to the TLS block, a heap
// allocation no other `ThreadResources` names; the value is moved whole
// between the handle, the reaper registry, and the reclaim path, so whichever
// thread holds it is the only one that frees it.
unsafe impl Send for ThreadResources {}

impl ThreadResources {
    /// Give up the resources of a thread of the captured process in the
    /// process a restore created, where its caps, its slab run and its
    /// grants name nothing and are not used: free its TLS block, unregister
    /// its demand stack on the new process's memmgr, which the restore gave
    /// the stack's region as captured, and release the reservations of its
    /// stack and IPC buffer, whose grant pages the restore does not map.
    fn discard_restored(self) {
        if let Some(l) = self.tls_layout {
            // SAFETY: the thread is not in this process, so nothing reads or
            // writes its TLS block, which `alloc_thread_tls` allocated with
            // `l` in the heap the restore kept.
            unsafe { dealloc(self.tls_block, l) };
        }
        crate::sys::reserve::unreserve_pages(self.ipc_buf.range);
        match self.stack {
            StackAlloc::Demand(g) => crate::os::seraph::unregister_guarded_stack(g),
            StackAlloc::Eager(e) => crate::sys::reserve::unreserve_pages(e.range),
        }
    }

    /// Reclaim every owned resource: delete the Thread cap (drives
    /// `dealloc_object(Thread)` — drain + `retype_free` + ancestor `dec_ref`),
    /// delete the done-notification cap, free the TLS block, and release the
    /// IPC buffer and the stack. A `done_notification` of 0 (the permanently
    /// null slot, set by a join whose wait failed) deletes nothing.
    ///
    /// # Safety
    /// The owning thread MUST have left user-mode (joined, or its kernel death
    /// notification observed). Reclaiming a still-running thread's stack/IPC/TLS
    /// is a use-after-free.
    unsafe fn reclaim(self) {
        let _ = syscall::cap_delete(self.done_notification);
        // Revoke the caps derived from this one first: the copy the thread
        // registered with procmgr (`register_with_procmgr`), and any a
        // debugger holds through it, which would otherwise keep the Thread
        // object, and the slab run below, alive.
        let _ = syscall::cap_revoke_all(self.thread_cap);
        let _ = syscall::cap_delete(self.thread_cap);
        // The Thread cap is now gone, so `dealloc_object(Thread)` has returned
        // the retype slot's bytes to the source MemoryObject. Hand the slab's
        // run back to memmgr's pool so the footprint stays bounded across a
        // thread-churn loop, rather than leaking a run per spawn until process
        // death (#274). Must follow the Thread cap delete above.
        crate::sys::alloc::seraph::slab_release_fresh(self.slab_region_id);
        if let Some(l) = self.tls_layout {
            // SAFETY: the thread has left user-mode, so nothing reads or
            // writes its TLS block, which `alloc_thread_tls` allocated with `l`.
            unsafe { dealloc(self.tls_block, l) };
        }
        // The thread has left user-mode and makes no further IPC, so its IPC
        // buffer page is no thread's live registered buffer.
        self.ipc_buf.release();
        free_stack(self.stack);
    }
}

pub struct Thread {
    res: ThreadResources,
    /// `Some((slot, generation))` when a kernel death observer is bound and a
    /// reaper-registry slot reserves this thread (the common case). `None` is
    /// the fallback when the reaper was unavailable at spawn — then a detached
    /// (un-joined) handle leaks its resources until process death, as before.
    reaper: Option<(u32, u32)>,
    /// The handle of a thread the application spawned, which a quiesce point
    /// refuses until it is joined or dropped; `None` for the runtime's own
    /// threads.
    held: Option<crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::CAP }>>,
}

// SAFETY: every resource is a plain cap slot, an owned pointer to a distinct
// heap allocation, or an owned stack or IPC-buffer mapping — none shared with
// any other thread; `reaper` is a plain index pair.
unsafe impl Send for Thread {}
// SAFETY: &Thread exposes no interior mutability; `join` consumes by value.
unsafe impl Sync for Thread {}

/// A spawned thread's stack. Either kind has `GUARD_PAGES` pages directly below
/// its lowest usable byte that nothing maps, so an overflow faults there and
/// the fault kills the process.
enum StackAlloc {
    /// A demand-paged process's stack: a reserved VA window whose usable pages
    /// the pager backs on first touch, above guard pages it declines.
    Demand(crate::os::seraph::GuardedStack),
    /// The stack of a process with no pager, mapped at spawn: a
    /// [`MappedGrant`] above `GUARD_PAGES` guard pages.
    Eager(MappedGrant),
}

impl StackAlloc {
    /// Initial stack pointer: top of the usable region, 16-byte aligned for the
    /// SysV ABI (the stack grows down).
    fn sp(&self) -> u64 {
        match self {
            StackAlloc::Demand(g) => g.usable_top() & !15,
            StackAlloc::Eager(e) => e.top() & !15,
        }
    }
}

/// Pages mapped read-write at spawn from one contiguous memmgr grant, in a page
/// reservation of their own above `guard_pages` pages left unmapped: the stack
/// of a process with no pager (`GUARD_PAGES` guard pages), and every spawned
/// thread's IPC buffer (one page, no guard). The pages are the process's own
/// grant, not a pager page, so they stay mapped until [`Self::release`]
/// unmaps them.
///
/// A process with no pager has no virtual-memory handler, so a fault on an
/// eager stack's guard takes the outcome of a fault with none bound and kills
/// the thread, and with it the process (docs/fault-handling.md § Reply,
/// § Crash Reports), as the pager's refusal of a demand stack's guard does.
struct MappedGrant {
    /// The whole reservation, guard pages lowest.
    range: crate::sys::reserve::ReservedRange,
    /// The grant mapped over the pages above the guard, held until they are
    /// unmapped.
    cap: u64,
    /// memmgr's id of the grant, which returns its run to the pool.
    region_id: u64,
    guard_pages: u64,
    pages: u64,
    /// The process's own address space, which maps the pages.
    aspace: u64,
}

impl MappedGrant {
    /// Reserve `guard_pages` plus `pages` pages in the calling process, the
    /// `pages` above the guard placed as `reserve_pages` places a range of
    /// their length, and map them from one contiguous memmgr grant
    /// (`memmgr_ep`). `what` names the use in the error.
    ///
    /// # Errors
    /// Returns an error when there is no memmgr, when the reservation or the
    /// grant fails, or when the map fails ([`mem_map_funded`], which tops the
    /// page-table pool up and maps again while it finds the pool exhausted);
    /// everything the call took is released first.
    ///
    /// [`mem_map_funded`]: crate::sys::alloc::seraph::mem_map_funded
    fn map(
        memmgr_ep: u64,
        aspace: u64,
        guard_pages: u64,
        pages: u64,
        what: &str,
    ) -> io::Result<MappedGrant> {
        use crate::sys::alloc::seraph::{mem_map_funded, slab_request_pages};
        use crate::sys::reserve::{reserve_guarded_pages, unreserve_pages};

        let fail = |step: &str| io::Error::other(format!("seraph: {what}: {step}"));
        if memmgr_ep == 0 {
            return Err(fail("no memmgr to grant its pages"));
        }
        // The pages above the guard take the alignment a reservation of their
        // length takes, so a stack of whole 64 KiB chunks, granted at a 64 KiB-aligned
        // frame, maps each chunk as one translation where the architecture has one.
        let range =
            reserve_guarded_pages(guard_pages, pages).map_err(|_| fail("VA reservation failed"))?;
        let Some((cap, _, region_id)) = slab_request_pages(memmgr_ep, pages) else {
            unreserve_pages(range);
            return Err(fail("frame grant failed"));
        };
        let grant = MappedGrant { range, cap, region_id, guard_pages, pages, aspace };
        // SAFETY: the pages lie in `range`, a fresh reservation this call
        // owns, so no Rust object or IPC buffer page lies in them; `aspace` is
        // this process's own.
        let mapped = unsafe {
            mem_map_funded(cap, aspace, grant.base(), 0, pages, syscall_abi::MAP_WRITABLE)
        };
        if mapped.is_err() {
            // A map refused part-way leaves the pages before the failing one
            // mapped, so the release unmaps the span before it frees anything.
            grant.release();
            return Err(fail("mem_map failed"));
        }
        Ok(grant)
    }

    /// Lowest mapped byte: the first page above the guard.
    fn base(&self) -> u64 {
        self.range.va_start() + self.guard_pages * PAGE_SIZE
    }

    /// Top of the mapped pages, the top of the reservation.
    fn top(&self) -> u64 {
        self.base() + self.pages * PAGE_SIZE
    }

    /// Unmap the pages, then release the reservation, delete the grant's cap,
    /// and return its run to memmgr. When the unmap fails, some pages may
    /// still be mapped, so the reservation, the cap and the run stay the
    /// process's for its lifetime rather than pass to a later reservation or
    /// back to memmgr's pool while mapped here. Call only once no thread uses
    /// the pages: none runs on them as its stack, and none that has them as
    /// its IPC buffer makes another IPC.
    fn release(self) {
        // SAFETY: the span is these pages, which no thread uses any more (the
        // caller's contract), so no live Rust object or IPC buffer page in use
        // lies in them.
        let unmapped = unsafe { syscall::mem_unmap(self.aspace, self.base(), self.pages) };
        if unmapped.is_err() {
            return;
        }
        crate::sys::reserve::unreserve_pages(self.range);
        let _ = syscall::cap_delete(self.cap);
        crate::sys::alloc::seraph::slab_release_fresh(self.region_id);
    }
}

/// Allocate a spawned thread's stack, guarded either way. A demand-paged
/// process gets a guarded demand stack of the requested size (at least
/// `DEFAULT_MIN_STACK_SIZE`, in whole pages) or `DEFAULT_DEMAND_STACK_PAGES`,
/// whichever is larger, rounded up to whole demand chunks: memmgr backs a
/// demand region in chunks aligned to its base, and a first fault with no
/// backed page beside it backs its whole chunk, so the stack's top chunk,
/// which the thread's first instruction backs, is a whole one, and a touch
/// within it (`os::seraph::thread::MAX_STACK_TOUCH_BYTES`) takes no other
/// chunk. A process with no pager gets an eager stack, a
/// [`MappedGrant`] of the requested size alone above `GUARD_PAGES` guard pages,
/// since each of its pages costs a frame at spawn.
///
/// # Errors
/// Returns the reservation's error: a demand-paged process whose demand stack
/// cannot be reserved does not take an eager stack instead, which would run
/// the thread on a smaller stack than the one its process's other threads get.
fn alloc_stack(
    info: &crate::os::seraph::StartupInfo,
    requested_bytes: usize,
) -> io::Result<StackAlloc> {
    let floor = crate::cmp::max(requested_bytes, DEFAULT_MIN_STACK_SIZE);
    let requested_pages = floor.div_ceil(PAGE_SIZE_USIZE) as u64;
    if info.pager_endpoint_cap != 0 {
        let usable_pages =
            crate::cmp::max(requested_pages, crate::os::seraph::DEFAULT_DEMAND_STACK_PAGES)
                .next_multiple_of(DEMAND_CHUNK_PAGES);
        crate::os::seraph::reserve_guarded_stack(usable_pages, GUARD_PAGES).map(StackAlloc::Demand)
    } else {
        MappedGrant::map(
            info.memmgr_endpoint,
            info.self_aspace,
            GUARD_PAGES,
            requested_pages,
            "thread stack",
        )
        .map(StackAlloc::Eager)
    }
}

/// Release a stack: a demand stack is unregistered (memmgr unmaps and reclaims
/// its backing frames) and its VA released once memmgr has answered
/// (`unregister_guarded_stack`); an eager stack is unmapped and its VA and
/// grant released ([`MappedGrant::release`]). Call only when the thread no
/// longer uses the stack — on the error unwind in [`Thread::new`] (before
/// start) or in [`Thread::join`] (after the thread has left user-mode).
fn free_stack(stack: StackAlloc) {
    match stack {
        StackAlloc::Demand(g) => crate::os::seraph::unregister_guarded_stack(g),
        StackAlloc::Eager(e) => e.release(),
    }
}

/// Unwind a spawn that failed after its `SpawnArgs` was built and before any
/// thread started with it: delete the done notification, drop the boxed
/// init, free the TLS block, and release the IPC buffer and the stack.
///
/// # Safety
/// `args` MUST come from `Box::into_raw` in [`Thread::new`], with no thread
/// started on it; `tls_block`/`tls_layout` MUST be that spawn's own
/// allocation, which nothing else references, and `ipc_buf` and `stack` that
/// spawn's own.
unsafe fn unwind_unstarted_spawn(
    args: *mut SpawnArgs,
    tls_block: *mut u8,
    tls_layout: Option<Layout>,
    ipc_buf: MappedGrant,
    stack: StackAlloc,
) {
    // SAFETY: the caller's contract makes `args` an unshared `Box::into_raw`.
    let args = unsafe { Box::from_raw(args) };
    // SAFETY: `args.init` came from `Box::into_raw` in `Thread::new`, and no
    // started thread took it over.
    drop(unsafe { Box::from_raw(args.init) });
    let _ = syscall::cap_delete(args.done_notification);
    if let Some(l) = tls_layout {
        // SAFETY: the caller's contract makes the block this spawn's own
        // allocation of `l`.
        unsafe { dealloc(tls_block, l) };
    }
    // No thread started, so none registered the page as its IPC buffer.
    ipc_buf.release();
    free_stack(stack);
}

impl Thread {
    /// # Safety
    /// See `std::thread::Builder::spawn_unchecked` for the caller-side
    /// safety contract.
    pub unsafe fn new(stack_bytes: usize, init: Box<ThreadInit>) -> io::Result<Thread> {
        let info = crate::os::seraph::try_startup_info().ok_or_else(|| {
            io::Error::other("std::os::seraph::_start has not initialised startup state")
        })?;

        // Reap any detached threads that have since died, freeing their CSpace
        // slots and RAM before this spawn reserves its own.
        reaper::sweep();
        hold_cspace_headroom(info.self_cspace);

        let stack = alloc_stack(info, stack_bytes)?;

        // The IPC buffer is a page of the process's own grant, mapped now and
        // until the thread is reclaimed, never a heap page the pager backs:
        // the kernel's IPC-buffer copies are not restartable, so a fault on
        // the page fails the IPC instead of reaching the pager
        // (docs/fault-handling.md § Kernel Copies).
        let ipc_buf =
            match MappedGrant::map(info.memmgr_endpoint, info.self_aspace, 0, 1, "IPC buffer") {
                Ok(buf) => buf,
                Err(e) => {
                    free_stack(stack);
                    return Err(e);
                }
            };

        // Allocate + populate the TLS block. Processes without a PT_TLS
        // segment have `tls_template_memsz == 0` and skip allocation —
        // `thread_configure_with_tls` is then called with tls_base=0.
        let (tls_block, tls_layout, tls_base) = match alloc_thread_tls(info) {
            Ok(triple) => triple,
            Err(e) => {
                ipc_buf.release();
                free_stack(stack);
                return Err(e);
            }
        };

        let bytes = syscall_abi::NOTIFICATION_RETYPE_BYTES;
        let done_notification = match crate::sys::alloc::seraph::object_slab_retype(bytes, |slab| {
            syscall::cap_create_notification(slab).ok()
        }) {
            Some(cap) => cap,
            None => {
                if let Some(l) = tls_layout {
                    // SAFETY: `alloc_thread_tls` allocated the block with `l`
                    // above, for this spawn alone.
                    unsafe { dealloc(tls_block, l) };
                }
                ipc_buf.release();
                free_stack(stack);
                return Err(io::Error::other("seraph: notification cap alloc failed"));
            }
        };

        let args = Box::into_raw(Box::new(SpawnArgs {
            ipc_buffer_vaddr: ipc_buf.base(),
            self_thread_cap: 0,
            init: Box::into_raw(init),
            done_notification,
            held: (!crate::os::seraph::thread::spawning_runtime_thread())
                .then(crate::os::seraph::checkpoint::Held::new),
            registration_deadline: crate::os::seraph::thread::spawning_runtime_thread()
                .then(crate::os::seraph::call_deadline)
                .flatten(),
        }));

        // Dedicated slab for the Thread retype slot, sized to the kernel's
        // debit (guard page, kstack, wrapper and TCB, extended-state save area, and
        // with shadow stacks on a shadow-stack page).
        let (thread_slab, thread_slab_region_id) =
            match thread_retype_bytes().and_then(crate::sys::alloc::seraph::object_slab_acquire_fresh)
            {
                Some(g) => (g.cap, g.region_id),
                None => {
                    // SAFETY: `args` came from `Box::into_raw` above and no thread started
                    // with it; the TLS block, IPC buffer, and stack are this spawn's own.
                    unsafe { unwind_unstarted_spawn(args, tls_block, tls_layout, ipc_buf, stack) };
                    return Err(io::Error::other("seraph: thread retype slab alloc failed"));
                }
            };
        // Place the new thread at the process's assigned level, or the one a
        // `spawn_at_priority` on this thread asked for, under the process's
        // own baseline band; the kernel refuses a level outside the band. A
        // process with no scheduling authority passes (0, 0) and its workers
        // land at the floor.
        let (spawn_sched_cap, spawn_priority) = if info.sched_control_cap != 0 {
            let requested = crate::os::seraph::thread::requested_spawn_priority();
            let level = if requested != 0 { requested } else { info.initial_priority };
            (info.sched_control_cap, level)
        } else {
            (0, 0)
        };
        let thread_cap =
            match syscall::cap_create_thread(
                thread_slab,
                info.self_aspace,
                info.self_cspace,
                spawn_sched_cap,
                spawn_priority,
            ) {
                Ok(cap) => cap,
                Err(_) => {
                    let _ = syscall::cap_delete(thread_slab);
                    // Retype failed, so the slab is virgin — return its run to
                    // memmgr's pool instead of leaking it until process death.
                    crate::sys::alloc::seraph::slab_release_fresh(thread_slab_region_id);
                    // SAFETY: `args` came from `Box::into_raw` above and no thread started
                    // with it; the TLS block, IPC buffer, and stack are this spawn's own.
                    unsafe { unwind_unstarted_spawn(args, tls_block, tls_layout, ipc_buf, stack) };
                    return Err(io::Error::other("seraph: thread cap alloc failed"));
                }
            };

        // The kernel bumped the source MemoryObject's refcount into the Thread
        // (`ancestor.inc_ref()` in `sys_cap_create_thread`), so the Thread keeps
        // the retype slot's backing alive on its own. The `thread_slab` cap slot
        // is now dead weight — delete it to reclaim the slot. The slot is freed
        // immediately; the MemoryObject's bytes are reclaimed when the Thread is.
        let _ = syscall::cap_delete(thread_slab);

        // SP at the top of the usable stack region, 16-byte aligned for SysV
        // ABI; the stack grows down toward its guard.
        let sp = stack.sp();
        let entry_addr = thread_entry as extern "C" fn(u64) -> ! as usize as u64;

        // SAFETY: the thread is bound to this process's own address space;
        // `thread_entry` is an `extern "C" fn(u64) -> !` taking `args`; `sp` is
        // the top of `stack`, allocated above for this thread alone and freed
        // only after it exits (the reaper); `tls_base` is 0 or the thread
        // pointer of the TLS block `alloc_thread_tls` built above for it alone.
        if let Err(_) = unsafe {
            syscall::thread_configure_with_tls(thread_cap, entry_addr, sp, args as u64, tls_base)
        } {
            // The thread was created but never started; deleting its cap drives
            // `dealloc_object(Thread)` (drain gates pass immediately — it never
            // ran) to reclaim the retype slot + ancestor bytes.
            let _ = syscall::cap_delete(thread_cap);
            // Thread destroyed → its retype bytes are back in the MemoryObject;
            // return the slab's run to memmgr's pool.
            crate::sys::alloc::seraph::slab_release_fresh(thread_slab_region_id);
            // SAFETY: `args` came from `Box::into_raw` above and no thread started
            // with it; the TLS block, IPC buffer, and stack are this spawn's own.
            unsafe { unwind_unstarted_spawn(args, tls_block, tls_layout, ipc_buf, stack) };
            return Err(io::Error::other("seraph: thread_configure failed"));
        }

        // Inherit the spawning thread's fault-handler bindings, every class,
        // onto this thread before it starts: the process's demand-paging pager
        // (procmgr binds it on the initial thread at creation, and each spawn
        // passes it on), and any other handler bound there; a copy of no
        // binding for a process with none. A failed copy fails the spawn: a
        // thread started without its pager would die on its first touch of an
        // unbacked demand page (its stack's, when the stack is demand-backed)
        // with a bare unhandled page fault instead of returning this error.
        // SAFETY: `args` was leaked via `Box::into_raw` above and is consumed
        // only by the child, which has not started.
        unsafe { (*args).self_thread_cap = thread_cap };
        if let Err(e) = syscall::thread_inherit_fault_handler(
            thread_cap,
            crate::os::seraph::current_thread_cap(),
            FAULT_CLASS_ALL,
        ) {
            // Never started: deleting its cap reclaims the Thread object, and
            // the slab's run goes back to memmgr's pool.
            let _ = syscall::cap_delete(thread_cap);
            crate::sys::alloc::seraph::slab_release_fresh(thread_slab_region_id);
            // SAFETY: `args` came from `Box::into_raw` above and no thread started
            // with it; the TLS block, IPC buffer, and stack are this spawn's own.
            unsafe { unwind_unstarted_spawn(args, tls_block, tls_layout, ipc_buf, stack) };
            return Err(io::Error::other(format!(
                "seraph: thread_inherit_fault_handler failed (error {e})"
            )));
        }

        // Bind a kernel death observer so a detached (un-joined) handle's
        // resources can be reclaimed by `reaper::sweep` once this thread leaves
        // user-mode. MUST be done before `thread_start` (binding a running
        // thread races the kernel's lock-free death-post reader). Best-effort:
        // if the reaper is unavailable, fall back to leak-on-detach (`None`).
        let reaper = reaper::register(thread_cap).ok();

        // `Interrupted` means this thread was stopped while the start waited
        // for the child to settle; nothing was started, so the start is
        // retried. Any other error leaves the child never started and is
        // fatal to the spawn.
        let started = loop {
            match syscall::thread_start(thread_cap) {
                Ok(()) => break true,
                Err(e) if e == SyscallError::Interrupted as i64 => {}
                Err(_) => break false,
            }
        };
        if !started {
            if let Some((slot, generation)) = reaper {
                reaper::release(slot, generation);
            }
            // Never started → safe to reclaim the Thread object immediately.
            let _ = syscall::cap_delete(thread_cap);
            // Thread destroyed → return the slab's run to memmgr's pool.
            crate::sys::alloc::seraph::slab_release_fresh(thread_slab_region_id);
            // SAFETY: `args` came from `Box::into_raw` above and no thread started
            // with it; the TLS block, IPC buffer, and stack are this spawn's own.
            unsafe { unwind_unstarted_spawn(args, tls_block, tls_layout, ipc_buf, stack) };
            return Err(io::Error::other("seraph: thread_start failed"));
        }

        Ok(Thread {
            res: ThreadResources {
                thread_cap,
                slab_region_id: thread_slab_region_id,
                done_notification,
                stack,
                ipc_buf,
                tls_block,
                tls_layout,
            },
            reaper,
            held: (!crate::os::seraph::thread::spawning_runtime_thread())
                .then(crate::os::seraph::checkpoint::Held::new),
        })
    }

    pub fn join(self) {
        // Move the resources out and suppress the Drop path; this handle is
        // joined, not detached.
        // SAFETY: `res`/`reaper` are valid initialised fields; `forget(self)`
        // below suppresses the destructor, so these reads are not double-frees.
        let res = unsafe { core::ptr::read(&self.res) };
        // SAFETY: as `res`; the count is released when this call returns.
        let _held = unsafe { core::ptr::read(&self.held) };
        let reaper = self.reaper;
        core::mem::forget(self);

        // Wait for the child to signal completion of its rust_start and reach
        // `notification_send`. After this its only remaining action is
        // `thread_exit` (in-kernel), so its stack, IPC buffer, and TLS block are
        // safe to reclaim. `reclaim` then deletes the done-notification cap, the
        // Thread cap (driving `dealloc_object(Thread)` — the drain gates pass
        // without spinning since the child has already exited), and frees the
        // memory. A spurious early wake only makes the cap delete briefly spin
        // in the kernel drain protocol — correct, never a use-after-free.
        // `Interrupted` (this thread was stopped and restarted, or interrupted
        // by an upcall) and a zero-bit return wait again: the child may still
        // be running. Any other error means the private done-notification cap
        // is gone and no wait can succeed; the child is then handed to the
        // reaper as if detached, so its kernel death notification reclaims it,
        // rather than reclaimed under a child that may still be in user mode.
        // Its done-notification index is first set to the permanently null slot
        // 0, so the later `reclaim` deletes nothing there rather than an
        // unrelated cap that has since taken the freed slot. Without a reaper
        // slot its resources are leaked until process death.
        let signalled = loop {
            match syscall::notification_wait(res.done_notification) {
                Ok(0) => {}
                Ok(_) => break true,
                Err(e) if e == SyscallError::Interrupted as i64 => {}
                Err(_) => break false,
            }
        };
        if signalled {
            // SAFETY: the child has left user-mode (it signalled
            // done_notification).
            unsafe { res.reclaim() };
            // Release this thread's reaper slot so its (eventual) death-post
            // is a no-op.
            if let Some((slot, generation)) = reaper {
                reaper::release(slot, generation);
            }
        } else {
            let mut res = res;
            res.done_notification = 0;
            match reaper {
                Some((slot, generation)) => {
                    if let Some(res) = reaper::detach(slot, generation, res) {
                        // SAFETY: the child already exited (its death-post was
                        // observed while still Reserved); reclaiming now is
                        // safe.
                        unsafe { res.reclaim() };
                    }
                }
                None => core::mem::forget(res),
            }
        }
        // Opportunistically reap any detached threads that have died.
        reaper::sweep();
    }
}

impl Drop for Thread {
    fn drop(&mut self) {
        // Dropping a `Thread` without `join()` is a detach: the child runs on
        // independently and the caller has no synchronisation point to know
        // when it leaves user-mode. Freeing the stack, IPC buffer, or TLS block
        // here would be a use-after-free — the TLS block would re-enter the
        // heap's free list, where the `FreeNode` metadata would clobber the
        // child's live TLS data, and the stack and IPC buffer would be unmapped,
        // or their VA and frames handed on, under the running child.
        //
        // Instead, hand ownership to the reaper registry: a kernel death
        // observer (bound in `new`) posts to one of the process's death
        // queues when the child exits or faults, and `reaper::sweep` (run on
        // every spawn, join, and detach) reclaims the resources then. If the
        // child has already died, `detach` returns the resources to reclaim
        // now.
        //
        // SAFETY: `res` is a valid initialised field; `ThreadResources` has no
        // `Drop` glue, so the field's automatic drop after this returns is a
        // no-op — no double-free of the bytes read out here.
        let res = unsafe { core::ptr::read(&self.res) };
        match self.reaper {
            Some((slot, generation)) => {
                if let Some(res) = reaper::detach(slot, generation, res) {
                    // SAFETY: the child already exited (its death-post was
                    // observed while still Reserved); reclaiming now is safe.
                    unsafe { res.reclaim() };
                }
                reaper::sweep();
            }
            None => {
                // No death observer was bound (the reaper was unavailable at
                // spawn): no signal will tell us when the child leaves
                // user-mode, so reclaiming now would be a use-after-free. Leak
                // the resources until process death (the pre-reaper fallback).
                core::mem::forget(res);
            }
        }
    }
}

/// Detached-thread reaper.
///
/// `std::thread` detach (dropping a `JoinHandle`) leaves a running child the
/// parent can no longer synchronise with. Reclaiming the child's kernel object
/// and heap/VA resources needs a surviving thread to act *after* the child
/// leaves user-mode. The kernel already provides that signal —
/// `SYS_THREAD_BIND_NOTIFICATION` posts a thread's death (exit or fault) to a
/// bound `EventQueue` — so no new syscall is required.
///
/// Every spawned thread binds a death observer (before `thread_start`) to one
/// of the process's death `EventQueue`s, with a generation-tagged correlator
/// that names a registry slot (`death_queues::slots`, the
/// `ruststd-death-queues` crate). The registry grows a slot at a time and the
/// queues a queue at a time, each with twice the last one's nodes
/// (`death_queues::DeathQueues`), so the threads a process can have bound at
/// once are bounded by memory, not by a fixed table. A joined thread reclaims
/// its own resources directly and frees its slot, unless its join wait
/// failed, in which case it is handed to the registry like a detached one; a
/// detached thread leaves its resources in the slot. `sweep` drains every
/// queue on every spawn, join, and detach, and reclaims any thread left in a
/// slot whose death-post has landed. The generation tag makes a stale post
/// for an already-joined or reused slot a no-op.
mod reaper {
    use super::ThreadResources;
    use crate::sys::alloc::seraph::SpinMutex;
    use crate::vec::Vec;
    use death_queues::DeathQueues;
    use death_queues::slots::{Detached, Registry, correlator};
    use syscall_abi::{
        EVENT_QUEUE_MAX_CAPACITY, PAGE_SIZE, SyscallError, WAIT_SET_MAX_MEMBERS,
        event_queue_retype_bytes,
    };

    /// Observer nodes of the process's first death `EventQueue`: the most
    /// whose queue, with one entry more than its nodes ([`create_queue`]),
    /// still fits one 4 KiB retype class (`event_queue_retype_bytes`), since
    /// `object_slab_retype` grants that class for any queue past the
    /// sub-page classes, so a smaller first pool would cost the same two-page
    /// grant. Each further queue has twice the last one's nodes
    /// ([`DeathQueues`]), up to `EVENT_QUEUE_MAX_CAPACITY` less one
    /// ([`create_queue`]).
    const FIRST_POOL_OBSERVERS: u32 = {
        let mut n: u64 = 1;
        while event_queue_retype_bytes(n + 2, n + 1) <= PAGE_SIZE {
            n += 1;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "`n` is below the page size in nodes, so it fits a u32"
        )]
        let nodes = n as u32;
        nodes
    };
    // The loop above starts at one node without checking it; this pins that
    // the first queue fits the class.
    const _: () = assert!(
        event_queue_retype_bytes(FIRST_POOL_OBSERVERS as u64 + 1, FIRST_POOL_OBSERVERS as u64)
            <= PAGE_SIZE
    );

    // Lock order: `QUEUES` before `SLOTS`. A drain holds `QUEUES` and takes
    // `SLOTS` per post; nothing takes `QUEUES` while holding `SLOTS`. The
    // byte heap's and the object slabs' locks are taken inside either (a
    // `Vec` growth, a queue's slab), and the allocator takes neither.
    // Reclaims, which make memmgr calls, run after both are released, except
    // that a drain whose list cannot grow (the byte heap is exhausted)
    // reclaims that thread in place, under `QUEUES`. A queue is created under
    // `QUEUES`, with the bind that needs it, so two binds racing for a full
    // set cannot both create a queue; that happens only when the set grows,
    // each further queue twice the last.

    /// The reaper's slot registry.
    // restore: rebound
    static SLOTS: SpinMutex<Registry<ThreadResources>> = SpinMutex::new(Registry::new());

    /// The process's death queues. No wait set holds them, so the set is
    /// created as wide as the kernel allows and `DeathQueues::grow` refuses
    /// a further queue past `WAIT_SET_MAX_MEMBERS - 1` queues without asking
    /// for a wider one.
    // restore: rebound
    static QUEUES: SpinMutex<DeathQueues> =
        SpinMutex::new(DeathQueues::new(FIRST_POOL_OBSERVERS, WAIT_SET_MAX_MEMBERS));

    /// Why [`register`] gave no slot.
    #[derive(Debug)]
    pub(super) enum RegisterError {
        /// The registry could not reserve a slot (no memory for the table,
        /// or every index taken).
        Registry,
        /// No death queue took the observer bind.
        Bind,
    }

    /// Create one death queue of `observers` observer nodes, at most
    /// `EVENT_QUEUE_MAX_CAPACITY - 1`, and one entry more than its nodes: a
    /// queue's pending posts can reach its nodes plus one ([`register`]).
    fn create_queue(observers: u32) -> Result<u64, i64> {
        let nodes = observers.min(EVENT_QUEUE_MAX_CAPACITY - 1);
        let entries = nodes + 1;
        let bytes = event_queue_retype_bytes(u64::from(entries), u64::from(nodes));
        crate::sys::alloc::seraph::object_slab_retype(bytes, |slab| {
            syscall::event_queue_create_observed(slab, entries, nodes).ok()
        })
        .ok_or(SyscallError::OutOfMemory as i64)
    }

    /// Take every pending death post off `queues`, handing the resources of
    /// each detached thread whose post it is to `out`, or reclaiming them
    /// here when `out` cannot grow.
    fn drain(queues: &DeathQueues, out: &mut Vec<ThreadResources>) {
        for &queue in queues.queues() {
            // Empty (WouldBlock) or gone: nothing more on this queue.
            while let Ok(death) = syscall::event_try_recv_death(queue) {
                let Some(res) = SLOTS.with(|slots| slots.death(death.correlator)) else {
                    continue;
                };
                if out.try_reserve(1).is_ok() {
                    out.push(res);
                } else {
                    // SAFETY: the death-post fired, so the thread has left
                    // user-mode; its resources are safe to reclaim.
                    unsafe { res.reclaim() };
                }
            }
        }
    }

    /// Reclaim the resources [`drain`] collected.
    fn reclaim_all(out: Vec<ThreadResources>) {
        for res in out {
            // SAFETY: each came from a death post: the thread has left
            // user-mode, so its stack/IPC/TLS and Thread cap are safe to
            // reclaim.
            unsafe { res.reclaim() };
        }
    }

    /// Reserve a registry slot and bind a kernel death observer on `thread_cap`,
    /// on the newest death queue with a free node, a further queue created when
    /// every queue is out of nodes ([`DeathQueues::bind`]). Every queue is
    /// drained first, in the same hold: a node returns when its thread is
    /// destroyed, which may precede the drain of that thread's post, so a bind
    /// on a node freed that way could otherwise stack posts past the queue's
    /// entries. After a queue's drain, its new posts come from the threads
    /// that held its nodes then, at most its nodes, and from the one thread
    /// this hold binds on it, which may take a node returned since the drain;
    /// every later bind drains it again first. Its pending posts therefore
    /// never exceed its nodes plus one, its entries ([`create_queue`]).
    /// Returns the slot and generation. Call before `thread_start`.
    ///
    /// # Errors
    /// [`RegisterError::Registry`] when no slot can be reserved;
    /// [`RegisterError::Bind`] when no queue takes the bind. The caller then
    /// leaks the thread's resources on detach, the fallback without a reaper.
    pub(super) fn register(thread_cap: u64) -> Result<(u32, u32), RegisterError> {
        let (slot, generation) =
            SLOTS.with(Registry::reserve).map_err(|_| RegisterError::Registry)?;
        let tag = correlator(slot, generation);
        let mut drained = Vec::new();
        let bound = QUEUES.with(|queues| {
            drain(queues, &mut drained);
            queues.bind(
                |queue| syscall::thread_bind_notification(thread_cap, queue, tag),
                create_queue,
                // Not reached: the set is created `WAIT_SET_MAX_MEMBERS`
                // wide, and `grow` refuses past that without calling this.
                |_, _| Err(SyscallError::OutOfMemory as i64),
            )
        });
        reclaim_all(drained);
        if bound.is_err() {
            release(slot, generation);
            return Err(RegisterError::Bind);
        }
        Ok((slot, generation))
    }

    /// Release a slot on join (resources reclaimed directly by the caller). A
    /// later death-post for this slot is ignored.
    pub(super) fn release(slot: u32, generation: u32) {
        SLOTS.with(|slots| slots.release(slot, generation));
    }

    /// Hand a detached thread's resources to the registry, or a joined
    /// thread's whose join wait failed (that caller clears `done_notification`
    /// first). If the child already died (its death-post was observed while
    /// `Reserved`), returns the resources for the caller to reclaim
    /// immediately; otherwise stores them for `sweep` and returns `None`.
    pub(super) fn detach(
        slot: u32,
        generation: u32,
        res: ThreadResources,
    ) -> Option<ThreadResources> {
        match SLOTS.with(|slots| slots.detach(slot, generation, res)) {
            Detached::Reclaim(res) => Some(res),
            Detached::Held => None,
            Detached::Leak(res) => {
                // The slot was released or reused under us: no death signal
                // can be trusted for it, so leak rather than risk a UAF on a
                // possibly live thread.
                core::mem::forget(res);
                None
            }
        }
    }

    /// Rebind the reaper to the process a restore created
    /// (docs/checkpoint-restore.md § Restore entry and handle rebinding):
    /// empty the registry and the death queues, whose caps name slots of the
    /// captured process and are not used, and discard the resources of the
    /// threads the registry held ([`ThreadResources::discard_restored`]).
    /// A quiesce point leaves no thread of the application alive or joinable,
    /// so the registry holds every thread the captured process had.
    // restore: reset
    pub(crate) fn rebind_threads() {
        let held = SLOTS.with(|slots| core::mem::replace(slots, Registry::new()));
        QUEUES.with(|queues| {
            *queues = DeathQueues::new(FIRST_POOL_OBSERVERS, WAIT_SET_MAX_MEMBERS);
        });
        for res in held.into_held() {
            res.discard_restored();
        }
    }

    /// Drain every death queue (non-blocking) and reclaim, once the queues
    /// are released, any detached thread whose death-post has landed. Called
    /// on every spawn, join, and detach.
    pub(super) fn sweep() {
        let mut drained = Vec::new();
        QUEUES.with(|queues| drain(queues, &mut drained));
        reclaim_all(drained);
    }
}

pub(crate) use reaper::rebind_threads;

/// Allocate a per-thread TLS block according to the architecture's variant,
/// populate it from the PT_TLS template recorded in `StartupInfo`, and
/// return `(block_ptr, layout, tls_base_va)`.
///
/// Returns `(ptr::null_mut(), None, 0)` when the binary has no PT_TLS.
fn alloc_thread_tls(
    info: &crate::os::seraph::StartupInfo,
) -> io::Result<(*mut u8, Option<Layout>, u64)> {
    if info.tls_template_memsz == 0 {
        return Ok((core::ptr::null_mut(), None, 0));
    }

    let (block_size, block_align, tls_base_offset) = process_abi::tls_block_layout(
        info.tls_template_memsz,
        info.tls_template_align,
    );
    if block_size == 0 {
        return Ok((core::ptr::null_mut(), None, 0));
    }

    let layout = Layout::from_size_align(block_size as usize, block_align as usize)
        .map_err(|_| io::Error::other("seraph: tls layout invalid"))?;
    // SAFETY: `layout` has a non-zero size and power-of-two alignment.
    let block = unsafe { alloc(layout) };
    if block.is_null() {
        return Err(io::Error::other("seraph: tls block allocation failed"));
    }

    // SAFETY: `block` owns `block_size` bytes.
    unsafe {
        core::ptr::write_bytes(block, 0, block_size as usize);
        if info.tls_template_filesz != 0 {
            core::ptr::copy_nonoverlapping(
                info.tls_template_vaddr as *const u8,
                block,
                info.tls_template_filesz as usize,
            );
        }
        let tls_base_va = (block as u64) + tls_base_offset;
        process_abi::tls_install_tcb(block, tls_base_offset, tls_base_va);

        Ok((block, Some(layout), tls_base_va))
    }
}

/// Set once procmgr refuses a registration `NOT_ATTACHABLE`: the process
/// declared itself undebuggable, which is one-way, so no later thread of it
/// sends one.
// restore: none
static REGISTRY_REFUSED: crate::sync::atomic::AtomicBool =
    crate::sync::atomic::AtomicBool::new(false);

/// Register the calling thread, a thread this module spawned, with procmgr
/// (`REGISTER_THREAD`, services/procmgr/docs/ipc-interface.md
/// § `REGISTER_THREAD`): hand it a copy of `self_thread_cap` with
/// `RIGHTS_THREAD`, so `ATTACH_PROCESS` lists the thread and procmgr can
/// bind its exception class under a badge of its own. Runs on the new
/// thread before its code, so the spawner never waits on procmgr, apart from
/// `os::seraph::thread::runtime_spawn`'s, which waits for its thread to reach
/// its wait, and whose call deadline the thread makes this call under
/// (`SpawnArgs::registration_deadline`), and that of a backed thread
/// (`os::seraph::thread::BuilderExt::spawn_backed`), which waits for its
/// thread's stack touch with no deadline; a thread that procmgr cannot serve
/// yet waits here alone. Best-effort: a refusal or
/// a failed call leaves the thread unregistered, and it runs as before,
/// apart from a call that failed after procmgr received it, cancelled
/// `Interrupted` or timed out at the spawner's deadline (`WouldBlock`),
/// which procmgr carried out. A failed call is not repeated, since a repeat
/// of one procmgr carried out would register the thread twice. A process
/// procmgr did not create (no procmgr endpoint) sends nothing.
fn register_with_procmgr(self_thread_cap: u64, ipc_buf: *mut u64) {
    use crate::sync::atomic::Ordering;
    use ipc::{procmgr_errors, procmgr_labels};

    if REGISTRY_REFUSED.load(Ordering::Relaxed) {
        return;
    }
    let procmgr = crate::os::seraph::try_startup_info().map_or(0, |info| info.procmgr_endpoint);
    if procmgr == 0 {
        return;
    }
    let Ok(cap) = syscall::cap_derive(self_thread_cap, syscall_abi::RIGHTS_THREAD) else {
        return;
    };
    let msg = ipc::IpcMessage::builder(procmgr_labels::REGISTER_THREAD).cap(cap).build();
    // SAFETY: `ipc_buf` is this thread's IPC buffer page, registered by the
    // caller just before; the cap moves to procmgr with the message. The call
    // carries the deadline the trampoline set for one of the runtime's own
    // threads, its spawner's, and otherwise none, waiting for procmgr's answer.
    match unsafe { crate::os::seraph::deadline_call(procmgr, &msg, ipc_buf) } {
        Ok(reply) => {
            for &extra in reply.caps() {
                let _ = syscall::cap_delete(extra);
            }
            if reply.label == procmgr_errors::NOT_ATTACHABLE {
                REGISTRY_REFUSED.store(true, Ordering::Relaxed);
            }
        }
        // The copy may not have moved: delete it. A slot it moved out of
        // holds a later generation, so the stale handle deletes nothing.
        Err(_) => {
            let _ = syscall::cap_delete(cap);
        }
    }
}

extern "C" fn thread_entry(arg: u64) -> ! {
    // SAFETY: arg was produced via `Box::into_raw(Box::new(SpawnArgs {..}))`
    // in Thread::new; this is the sole consumer.
    let mut args = unsafe { Box::from_raw(arg as *mut SpawnArgs) };
    crate::os::seraph::set_current_thread_cap(args.self_thread_cap);
    // SAFETY: `ipc_buffer_vaddr` is the page Thread::new mapped from a grant
    // for this thread alone; no Rust object lives in it, and std
    // reaches it only through the raw `current_ipc_buf` pointer, holding no
    // reference across an IPC syscall.
    if unsafe { syscall::ipc_buffer_set(args.ipc_buffer_vaddr) }.is_ok() {
        // SAFETY: the page was registered for this thread just above; a
        // refused registration leaves the TLS pointer null.
        unsafe { crate::os::seraph::set_current_ipc_buf(args.ipc_buffer_vaddr as *mut u64) };
        let (cap, buf) = (args.self_thread_cap, args.ipc_buffer_vaddr as *mut u64);
        match args.registration_deadline {
            Some(deadline) => crate::os::seraph::with_call_deadline(deadline, || {
                register_with_procmgr(cap, buf);
            }),
            None => register_with_procmgr(cap, buf),
        }
    }

    // SAFETY: args.init was produced via `Box::into_raw(init)` in
    // Thread::new; consumed exactly once here.
    let init_box = unsafe { Box::from_raw(args.init) };

    // `init` installs this thread's handle as its native-TLS `CURRENT`
    // (so `thread::current()` here is the `JoinHandle`'s thread) before
    // any heap (de)allocation, then frees the `ThreadInit` box and returns
    // the entry point.
    let rust_start = init_box.init();
    let done_notification = args.done_notification;
    let held = args.held.take();
    drop(args);
    rust_start();

    // `guard::enable` is a no-op on this target, so this thread runs its
    // `thread_local!` destructors and releases its `CURRENT` handle itself,
    // as hermit's `thread_start` does. Both touch the TLS block, which
    // `join` frees once the done signal arrives, so they come first.
    // SAFETY: this is thread exit: the thread's Rust code has returned, so no
    // reference to its TLS variables is live.
    unsafe { crate::sys::thread_local::destructors::run() };
    crate::rt::thread_cleanup();
    // Uncounted before the done signal, so a join that returns finds the
    // thread ended.
    drop(held);

    // `thread_exit` diverges without unwinding, so every local is dropped
    // above; only the plain cap slot crosses into the tail.
    let _ = syscall::notification_send(done_notification, 1);
    syscall::thread_exit();
}

/// The CPUs the kernel brought up at boot (`SystemInfoType::CpuCount`), every
/// one of which may run the process's threads. A count the kernel does not
/// give, or that is zero or past `usize`, is an error, as upstream reports a
/// count it cannot read.
pub fn available_parallelism() -> io::Result<NonZero<usize>> {
    syscall::system_info(SystemInfoType::CpuCount as u64)
        .ok()
        .and_then(|count| usize::try_from(count).ok())
        .and_then(NonZero::new)
        .ok_or_else(|| io::const_error!(io::ErrorKind::Unsupported, "the CPU count is unavailable"))
}

pub fn current_os_id() -> Option<u64> {
    None
}

pub fn yield_now() {
    let _ = syscall::thread_yield();
}

pub fn set_name(_name: &CStr) {
    // No kernel-side thread name concept; diagnostic labels are std-side.
}

pub fn sleep(dur: Duration) {
    // `thread_sleep` can end before `dur` elapses: a stop and restart of this
    // thread, or an upcall to it, returns `Interrupted`, and a park refused by
    // a coalesced wake returns `Ok` without sleeping. `sleep` cannot report
    // either and must never sleep less than `dur`, so every return, `Ok`
    // included, retries for whatever remains; any other error yields first
    // rather than spinning on the syscall. The loop returns only once `dur` has
    // elapsed since the first call.
    let start = crate::time::Instant::now();
    let mut left = dur;
    loop {
        // Round up to whole ms so a sub-ms sleep (or remainder) still sleeps.
        let ms = u64::try_from(left.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX);
        match syscall::thread_sleep(ms) {
            Ok(()) => {}
            Err(e) if e == SyscallError::Interrupted as i64 => {}
            Err(_) => yield_now(),
        }
        match dur.checked_sub(start.elapsed()) {
            Some(rest) if !rest.is_zero() => left = rest,
            _ => return,
        }
    }
}
