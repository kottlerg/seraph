// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/main.rs

//! ktest — Seraph kernel test binary.
//!
//! Loaded by the kernel in place of real init. Swap the harness by
//! re-composing the bootloader bundle with `cargo xtask mkdisk
//! --harness ktest` (and revert via `--harness init`); the bundle's
//! `init` entry decides which binary the bootloader hands off to.
//! Receives the same initial capability set that init would, then:
//!
//! 1. **Tier 1** (`unit/`)        — exercises the kernel syscalls in isolation
//!    (exceptions listed in `core/ktest/README.md` § Tier 1).
//! 2. **Tier 2** (`integration/`) — cross-subsystem scenario tests.
//! 3. **Tier S** (`stress/`)      — stress tests: race conditions, resource exhaustion,
//!    deep capability trees, and concurrent operations.
//! 4. **Tier 3** (`bench/`)       — cycle-accurate benchmarks (`rdtsc` / `csrr cycle`).
//! 5. **Tier I** (`icount.rs`)    — instruction counts, in the benchmark image and a focused
//!    build only.
//!
//! Results are printed to the serial console via hardware I/O and to the
//! framebuffer. Each test logs a start line, then `PASS` or `FAIL`. A summary
//! and the terminal marker follow; ktest then shuts the machine down per
//! `KtestConfig::DEFAULT.shutdown_policy`, or exits its thread.
//!
//! See `core/ktest/README.md` for the full test structure and output format.
//!
//! # Scratch VAs
//!
//! Tests map, unmap, and reprotect pages of ktest's own address space only at
//! scratch VAs: the low band `[0x1_4000_0000, 0x2_0000_0000)`, the high band
//! `[0x3E_0000_0000, 0x3F_0000_0000)`, the top page of the user half
//! (`sysinfo::user_va_top`), and, on x86-64, the top two pages of the user
//! half. ktest's own memory lies in none of them: the kernel places its image
//! (every static: child stacks, IPC pages, argument blocks), its boot stack,
//! and its `InitInfo` page in the `shared/process-layout` windows
//! (`0x21_0000_0000` up to the image's end) or at the kernel's fallback
//! addresses above `0x3F_FFFF_0000`. The image window ends at `0x38_0000_0000`;
//! the kernel's placement check admits an image up to
//! `process_layout::FIXED_IMAGE_ZONE_END`, so the image clears the high band
//! only because ktest's image is far smaller than the 24 GiB below it. The
//! framebuffer and serial MMIO mappings end below the main thread's IPC page at
//! `INIT_IPC_BUFFER_VA`, checked where they are mapped, and the page below the
//! low band ([`SCRATCH_LOW_BASE`]); ktest has no heap. A
//! test that forms a Rust reference into a scratch page ends it before the page
//! is unmapped or remapped, so a mapping change at a scratch VA meets the
//! `# Safety` contracts of `syscall::mem_map` and its siblings. Tests run one
//! at a time; children reach a scratch page only as their test directs.
//!
//! The one mapping change to ktest's own memory is [`GuardedStack::top`]'s:
//! it unmaps the guard pages of a child-stack static, inside ktest's image.
//! No code reads, writes or references a guard, so the unmap meets
//! `syscall::mem_unmap`'s contract for a part of a live object reached only
//! through raw pointers. Besides the scratch VAs, the only other mapping
//! changes are the framebuffer and serial MMIO mappings above and the main
//! thread's IPC page (`map_ipc_buffer`), all made before the first test.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use process_layout::STACK_GUARD_PAGES;

mod alias_span;
mod arch;
mod bench;
mod cmdline;
mod cpu_sample;
mod cspace_geometry;
mod frame_pool;
mod framebuffer;
mod icount;
mod init_info;
mod integration;
mod klog;
mod latency;
mod page_view;
mod program_space;
mod serial;
mod spawn;
mod stress;
mod tally;
mod unit;
mod upcall;
mod zero_loop;

/// `SYS_SYSTEM_INFO(InstructionCacheSyncs)` as ktest's entry reads it, before
/// ktest maps anything: the kernel's instruction-fetch synchronisations of the
/// boot, its Phase-9 one for ktest's own image among them
/// (`unit::sysinfo::boot_image_synchronised`), or [`BOOT_ICACHE_SYNCS_UNREAD`]
/// until a read succeeds.
pub(crate) static BOOT_ICACHE_SYNCS: AtomicU64 = AtomicU64::new(BOOT_ICACHE_SYNCS_UNREAD);

/// The [`BOOT_ICACHE_SYNCS`] value that holds no count: the entry's
/// `system_info` read failed (or has not run), which the test reports as that
/// failure rather than as a boot without a sync. No boot's count reaches it.
pub(crate) const BOOT_ICACHE_SYNCS_UNREAD: u64 = u64::MAX;

/// Base of the low scratch band (crate docs § Scratch VAs).
pub(crate) const SCRATCH_LOW_BASE: u64 = 0x1_4000_0000;

// ── Test infrastructure ───────────────────────────────────────────────────────

/// Return type for every test function.
///
/// On failure the `Err` string is a static reason message logged immediately
/// after the test name.
pub type TestResult = Result<(), &'static str>;

/// Counts tests that returned `Ok(())`.
pub static PASS_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Counts tests that returned `Err(...)`.
pub static FAIL_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Run one test body in a stack frame of its own.
///
/// [`run_test!`] and [`run_integration_test!`] call every body through this
/// function. Each body is a distinct closure type, so each gets its own
/// instance, and `#[inline(never)]` keeps that instance out of the `run_all`
/// that registers the test. The stack a test run needs is then the deepest
/// single test, not one `run_all` frame holding the locals of every test
/// inlined into it, which a release build makes over 10 KiB of init's 16 KiB
/// stack.
#[doc(hidden)]
#[inline(never)]
pub fn run_isolated(body: impl FnOnce() -> TestResult) -> TestResult
{
    body()
}

/// Run a named unit test and update the global pass/fail counters.
///
/// `$name` must be a string literal (used with `concat!` for zero-cost
/// log messages). `$body` is an expression evaluating to [`TestResult`]; it
/// runs in a closure through [`run_isolated`], so it cannot `return` from or
/// `?` out of the caller.
///
/// Prints `RUN <name>` before the body, then one line per test: `PASS <name>`
/// or `FAIL <name>` followed by the failure reason. Tests always continue past failures. Before that line it checks
/// the frame pool's entries (`frame_pool::check_slots`), which logs a
/// `BUG frame pool entry changed` line for each entry the test, or a
/// stray write during it, changed. The RUN line means a test
/// that hangs identifies itself in the serial log instead of leaving only
/// the previous test's PASS line as the last output.
///
/// In a focused build, a test whose name the build's selection does not
/// select ([`cmdline::KtestConfig::selects`]) is skipped: it logs no line and
/// counts in neither counter.
///
/// To add a new unit test: write a function returning `TestResult`, then
/// call `run_test!("subsystem::test_name", fn_name(ctx))` in the relevant
/// `run_all` function. An architecture-specific unit test goes under
/// `src/arch/<arch>/` and is registered from that module's `run_unit`.
#[macro_export]
macro_rules! run_test {
    ($name:literal, $body:expr) => {{
        if $crate::cmdline::KtestConfig::BUILT.selects($name)
        {
            $crate::log(concat!("RUN ", $name));
            let result: $crate::TestResult = $crate::run_isolated(|| $body);
            $crate::frame_pool::check_slots();
            match result
            {
                Ok(()) =>
                {
                    $crate::log(concat!("PASS ", $name));
                    $crate::PASS_COUNT.fetch_add(1, ::core::sync::atomic::Ordering::Relaxed);
                }
                Err(reason) =>
                {
                    $crate::log(concat!("FAIL ", $name));
                    $crate::log(reason);
                    $crate::FAIL_COUNT.fetch_add(1, ::core::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }};
}

/// Run a named integration test and update the global pass/fail counters.
///
/// Like [`run_test!`] (the frame-pool check and the selection included) but emits a
/// `"<name> starting"` line before running the test body. Integration tests typically emit step-by-step
/// progress logs from within their body; the starting line marks their
/// beginning and the PASS/FAIL line marks their end.
///
/// To add a new integration test: implement it in `integration/`, declare
/// it with `pub mod`, then call `run_integration_test!` in `run_all`. An
/// architecture-specific scenario goes under `src/arch/<arch>/` and is
/// registered from that module's `run_integration`.
#[macro_export]
macro_rules! run_integration_test {
    ($name:literal, $body:expr) => {{
        if $crate::cmdline::KtestConfig::BUILT.selects($name)
        {
            $crate::log(concat!($name, " starting"));
            let result: $crate::TestResult = $crate::run_isolated(|| $body);
            $crate::frame_pool::check_slots();
            match result
            {
                Ok(()) =>
                {
                    $crate::log(concat!("PASS ", $name));
                    $crate::PASS_COUNT.fetch_add(1, ::core::sync::atomic::Ordering::Relaxed);
                }
                Err(reason) =>
                {
                    $crate::log(concat!("FAIL ", $name));
                    $crate::log(reason);
                    $crate::FAIL_COUNT.fetch_add(1, ::core::sync::atomic::Ordering::Relaxed);
                }
            }
        }
    }};
}

/// Context passed to all test functions.
///
/// Carries the boot-provided resources tests need: ktest's own `AddressSpace`,
/// `CSpace` and `Thread` caps, the first RAM Memory cap, the `SbiControl`,
/// `SchedControl` and `EntropyControl` caps, the IPC buffer pointer, and the
/// `InitInfo` VA. Pass by shared reference to test functions.
pub struct TestContext
{
    /// ktest's own `AddressSpace` capability slot, provided by the kernel.
    ///
    /// Used for memory management tests, thread creation (threads must be
    /// bound to an address space), and hardware access tests.
    pub aspace_cap: u64,

    /// ktest's own `CSpace` capability slot, provided by the kernel: the
    /// `CSpace` a test copies caps into, or gives a thread it creates.
    pub cspace_cap: u64,

    /// ktest's own `Thread` capability slot (CONTROL right), provided by
    /// the kernel via `InitInfo::thread_cap`. Tests that need to pin the
    /// harness thread to a specific CPU for the duration of a test use this
    /// cap.
    pub thread_cap: u64,

    /// Pointer to the main thread's IPC buffer page (4 KiB, page-aligned).
    ///
    /// Mapped by `map_ipc_buffer` before any tests run. Passed into
    /// `ipc::ipc_call` / `ipc::ipc_recv` / `ipc::ipc_reply` as the buffer
    /// for the snapshot copy. The returned `IpcMessage` owns data words
    /// and received cap-slot indices.
    pub ipc_buf: *mut u64,

    /// First RAM Memory cap slot in ktest's `CSpace`, kernel-minted at
    /// Phase 7. ktest is loaded as init and inherits the RAM Memory caps
    /// directly (the same caps init forwards to memmgr). Used by tests
    /// that need to inspect the rights/state of an actual RAM cap; the
    /// `frame_pool` slots are single-page frames split from this cap's tail,
    /// leaving its head at `memory_base`.
    pub memory_base: u64,

    /// RISC-V SBI control cap (slot index), kernel-minted in init's
    /// initial cap set. Zero on x86-64, where SBI is unavailable.
    /// Tests of `SYS_SBI_CALL` use this cap.
    pub sbi_control_cap: u64,

    /// Root `SchedControl` cap (slot index), kernel-minted in init's initial
    /// cap set, spanning the full userspace priority range `[1, PRIORITY_MAX]`.
    /// ktest is loaded as init, so it holds the unsplit root. Priority tests
    /// pass it (or a narrower derivation) as the `SchedControl` argument of
    /// `SYS_THREAD_SET_PRIORITY` and `SYS_CAP_CREATE_THREAD`.
    pub sched_control_cap: u64,

    /// Root `EntropyControl` cap (Contribute), kernel-minted in init's initial
    /// cap set on both architectures and named by its descriptor alone; zero
    /// when no descriptor names one. Tests of `SYS_ENTROPY_CONTRIBUTE` use it.
    pub entropy_control_cap: u64,

    /// Root `PmuControl` cap (Configure), kernel-minted in init's initial cap
    /// set and named by its descriptor alone; zero when no descriptor names
    /// one. Tests of `SYS_PMU_*` use it.
    pub pmu_control_cap: u64,

    /// Root `KernelLog` cap (Read), kernel-minted in init's initial cap set
    /// on both architectures and named by its descriptor alone; zero when no
    /// descriptor names one. ktest reads the kernel log through it
    /// (`klog`), and the tests of `SYS_KERNEL_LOG_READ` and
    /// `SYS_KERNEL_LOG_BIND` use it.
    pub kernel_log_cap: u64,

    /// VA of the read-only `InitInfo` page, as delivered in the entry
    /// register — the kernel's per-boot `choose_init_layout` draw (ASLR,
    /// #39). Layout tests assert window membership on it.
    pub init_info_va: u64,
}

/// One 4 KiB page of a [`GuardedStack`].
#[repr(C, align(4096))]
pub struct StackPage([u8; 4096]);

/// ktest's own address-space cap, through which [`GuardedStack::top`] unmaps
/// a stack's guard; stored by `run` before any test starts.
static SELF_ASPACE: AtomicU64 = AtomicU64::new(0);

/// A stack for a child thread: `PAGES` pages, page-aligned, with the
/// `STACK_GUARD_PAGES` guard pages every userspace stack keeps below them
/// (docs/build-system.md § Custom Targets gives the span they cover).
///
/// [`top`](Self::top) unmaps the guard pages on the stack's first use, so a
/// frame that overflows the stack faults in the guard instead of writing the
/// statics below it. Rust code never reads or writes the guard. The topmost
/// 16 bytes of the last page hold the flag that records the unmap; the
/// thread's stack is the [`BYTES`](Self::BYTES) below them.
#[repr(C, align(4096))]
pub struct GuardedStack<const PAGES: usize>
{
    guard: [StackPage; STACK_GUARD_PAGES as usize],
    stack: [StackPage; PAGES],
}

/// 16 KiB stack for a child thread, above its guard pages ([`GuardedStack`]).
///
/// A test fixture: the size bounds only the call depth of ktest's own child
/// entry points, not any capacity of the system under test.
///
/// Declare one as `static mut CHILD_STACK: ChildStack = ChildStack::ZERO` in
/// any test module that spawns a child thread, reach it only through
/// `core::ptr::addr_of!(CHILD_STACK)`, never a reference, and pass
/// `ChildStack::top` of that pointer (under its `# Safety`) to
/// `thread_configure` as the initial stack pointer.
///
/// A test that needs a child thread declares its own static stacks, or, as most
/// stress cells do, takes them from the shared `stress::STRESS_STACKS` array,
/// which the cells use one after another. A stack is handed to one thread at
/// a time: a test starts a child on it only once the stack's previous child
/// has exited or never started, which is what `spawn::configure_and_start`'s
/// contract asks of the caller. Every test reaps each child it starts on one
/// of these stacks before it returns, on every path: through the child's
/// `spawn::SpawnedChild` guard, whose drop deletes the caps the test has not,
/// or, for a thread it creates directly, by its own cleanup on every path. So
/// the rule holds across test boundaries whether the earlier test passed or
/// failed.
pub type ChildStack = GuardedStack<4>;

impl<const PAGES: usize> GuardedStack<PAGES>
{
    /// Bytes of the stack a thread runs on: every page above the guard but
    /// the 16 bytes at the top that hold the unmap flag.
    pub const BYTES: usize = PAGES * 4096 - 16;

    pub const ZERO: Self = Self {
        guard: [const { StackPage([0; 4096]) }; STACK_GUARD_PAGES as usize],
        stack: [const { StackPage([0; 4096]) }; PAGES],
    };

    /// The flag at the top of the stack at `ptr` that records its guard's
    /// unmap; its address is the stack top.
    ///
    /// # Safety
    ///
    /// As [`top`](Self::top).
    unsafe fn guard_unmapped(ptr: *const Self) -> &'static AtomicBool
    {
        let flag = ptr.wrapping_add(1).cast::<u8>().wrapping_sub(16);
        // SAFETY: `ptr` is a static stack (the caller's contract), so `flag`
        // lies in its last page, 16 bytes below its end, and lives for the
        // boot. No thread's stack reaches it (a thread runs below it), so only
        // this atomic accesses the byte, and a zero byte is a valid `false`.
        unsafe { &*flag.cast::<AtomicBool>() }
    }

    /// Virtual address of the top of the stack at `ptr`, the value to pass as
    /// the initial stack pointer (the stack grows downward). Takes a raw
    /// pointer to avoid creating a reference to a `static mut`: pass
    /// `core::ptr::addr_of!(STACK)` as the argument.
    ///
    /// The first call for a stack unmaps its guard pages. A failed unmap is
    /// fatal to the run: it logs and halts, so no test runs on a stack
    /// without its guard.
    ///
    /// # Safety
    ///
    /// `ptr` is the address of a `GuardedStack` that a `static` holds (the
    /// static itself, an element of a static array, or a field of a static),
    /// taken with `addr_of!`, and the program forms no reference to that
    /// `GuardedStack` or to anything that contains it. The guard's unmap then
    /// meets `syscall::mem_unmap`'s contract, and the flag lives for the boot.
    #[must_use]
    pub unsafe fn top(ptr: *const Self) -> u64
    {
        // SAFETY: the caller's contract is `guard_unmapped`'s.
        let flag = unsafe { Self::guard_unmapped(ptr) };
        if !flag.swap(true, Ordering::AcqRel)
        {
            // SAFETY: the span is the first `STACK_GUARD_PAGES` page-aligned
            // pages of the static `GuardedStack` at `ptr`, its private `guard`
            // field: part of a live object that `mem_unmap`'s contract allows
            // in the span, since no code reads or writes the field and, by
            // this function's contract, no reference covers it. No IPC page
            // lies in it.
            let unmapped = unsafe {
                syscall::mem_unmap(
                    SELF_ASPACE.load(Ordering::Acquire),
                    ptr as u64,
                    u64::from(STACK_GUARD_PAGES),
                )
            };
            if unmapped.is_err()
            {
                log("FATAL: cannot unmap a child stack's guard");
                halt();
            }
        }
        core::ptr::from_ref(flag) as u64
    }

    /// [`top`](Self::top) of element `index` of the stack array at `stacks`
    /// (`core::ptr::addr_of!(STACKS)`), the bounds-checked form of
    /// `top(addr_of!(STACKS[index]))`.
    ///
    /// # Safety
    ///
    /// `stacks` is the address of an array of stacks that a `static` holds,
    /// taken with `addr_of!`, and the program forms no reference to the array
    /// or to anything that contains it: [`top`](Self::top)'s contract for
    /// each element.
    ///
    /// # Errors
    ///
    /// A fixed message when `index` is past the array's end.
    pub unsafe fn top_at<const N: usize>(
        stacks: *const [Self; N],
        index: usize,
    ) -> Result<u64, &'static str>
    {
        let stack = elem_ptr(stacks, index).ok_or("child stack index past its array")?;
        // SAFETY: `stack` is an element of the static array at `stacks`, which
        // the caller's contract keeps free of references.
        Ok(unsafe { Self::top(stack) })
    }

    /// Bytes of the stack at `ptr` its threads have used: from the top down
    /// to the lowest non-zero byte, or 0 when none is. A stack slot that
    /// still holds zero reads as unused, so the count is a lower bound that
    /// can fall short of the true depth by at most the zero bytes below the
    /// lowest written one. Takes a raw pointer for the reason
    /// [`top`](Self::top) does.
    ///
    /// # Safety
    ///
    /// `ptr` points to a stack that was zero at the boot's start
    /// ([`ZERO`](Self::ZERO)), and no thread runs on it during the call:
    /// every thread that ran on it has exited or been deleted.
    #[must_use]
    pub unsafe fn used_bytes(ptr: *const Self) -> usize
    {
        // SAFETY: `ptr` points to a live stack (the caller's contract); the
        // projection only computes the field's address.
        let base = unsafe { core::ptr::addr_of!((*ptr).stack) }.cast::<u8>();
        let lowest = (0..Self::BYTES).find(|&i| {
            // SAFETY: i is below `BYTES`, so the byte lies inside the stack,
            // above the guard.
            let byte = unsafe { base.add(i) };
            // SAFETY: `byte` is inside the stack, and the caller's contract
            // leaves no thread writing it.
            unsafe { byte.read() != 0 }
        });
        lowest.map_or(0, |i| Self::BYTES.saturating_sub(i))
    }
}

// ── IPC buffer ────────────────────────────────────────────────────────────────

/// A page-aligned IPC buffer page for one child thread: the ABI's IPC buffer is
/// one page per thread, which holds the whole message layout.
///
/// Declare one per concurrently running child as a `static mut` (or an array
/// of them), as for [`ChildStack`], and create the child with its address
/// (`spawn::new_child_with_buffer`). A page serves one thread at a time: a
/// child is started with it only once the page's previous user has exited,
/// which holds across test boundaries for the reason the [`ChildStack`] rule
/// does. ktest's main thread has its own page (`map_ipc_buffer`).
#[repr(C, align(4096))]
pub struct IpcPage([u64; 512]);

impl IpcPage
{
    pub const ZERO: IpcPage = IpcPage([0u64; 512]);

    /// Address of the page at `ptr`, the IPC buffer address to
    /// create a thread with.
    ///
    /// Takes a raw pointer to avoid creating a reference to a `static mut` —
    /// pass `core::ptr::addr_of_mut!(PAGE)`.
    #[must_use]
    pub fn addr(ptr: *mut Self) -> u64
    {
        ptr as u64
    }

    /// [`addr`](Self::addr) of element `index` of the page array at `pages`
    /// (`core::ptr::addr_of_mut!(PAGES)`), the bounds-checked form of
    /// `addr(addr_of_mut!(PAGES[index]))`.
    ///
    /// # Errors
    ///
    /// A fixed message when `index` is past the array's end.
    pub fn addr_at<const N: usize>(pages: *mut [Self; N], index: usize)
    -> Result<u64, &'static str>
    {
        elem_ptr_mut(pages, index)
            .map(Self::addr)
            .ok_or("IPC page index past its array")
    }
}

/// Pointer to element `index` of the array at `array`, or `None` past its
/// end: the bounds-checked form of `addr_of!(ARRAY[index])` for a `static
/// mut` array, which forms no reference to the static.
#[must_use]
pub fn elem_ptr<T, const N: usize>(array: *const [T; N], index: usize) -> Option<*const T>
{
    (index < N).then(|| array.cast::<T>().wrapping_add(index))
}

/// [`elem_ptr`] for a mutable pointer, the form of `addr_of_mut!(ARRAY[index])`.
#[must_use]
pub fn elem_ptr_mut<T, const N: usize>(array: *mut [T; N], index: usize) -> Option<*mut T>
{
    (index < N).then(|| array.cast::<T>().wrapping_add(index))
}

// ── Entry point ───────────────────────────────────────────────────────────────

/// Kernel entry point for ktest.
///
/// `info_ptr` — virtual address of the read-only [`InitInfo`](init_protocol::InitInfo)
/// page mapped by the kernel. Provided as the initial argument (same as for real init).
#[unsafe(no_mangle)]
pub extern "C" fn _start(info_ptr: u64) -> !
{
    run(info_ptr)
}

/// Map a pool frame, held for the boot, as the IPC buffer page of ktest's main
/// thread, and return its address. ktest is loaded as init, so the kernel
/// created that thread with its buffer at `INIT_IPC_BUFFER_VA`. A failure is
/// fatal to the run: it logs and halts, since every IPC test needs the page.
fn map_ipc_buffer(aspace_cap: u64) -> *mut u64
{
    use init_protocol::INIT_IPC_BUFFER_VA;
    let mapped = frame_pool::alloc_for_boot().is_some_and(|frame| {
        // SAFETY: nothing of ktest's lies at `INIT_IPC_BUFFER_VA`: its image,
        // boot stack and `InitInfo` are above it, and the framebuffer and
        // serial mappings end below it, which each checks where it is mapped. The
        // page stays mapped for the boot, reached only through the raw
        // `TestContext::ipc_buf` pointer.
        unsafe {
            syscall::mem_map(
                frame,
                aspace_cap,
                INIT_IPC_BUFFER_VA,
                0,
                1,
                syscall::MAP_WRITABLE,
            )
        }
        .is_ok()
    });
    if !mapped
    {
        log("FATAL: mapping the main thread's IPC page failed");
        halt();
    }
    INIT_IPC_BUFFER_VA as *mut u64
}

/// Fund extra page-table growth budget on ktest's own (boot) `AddressSpace`
/// via the real userspace mechanism, `pool_donate` off an
/// inherited RAM Memory cap. Drivers fund this way after obtaining a Memory cap
/// from memmgr; ktest has no memmgr, so it draws on the kernel-minted RAM caps it
/// inherits as init.
///
/// Mappings into ktest's boot AS draw intermediate page tables from that AS's
/// own pool (`core/kernel/docs/memory-internals.md` § Page Table Node Ownership).
/// The seeded `INIT_ASPACE_PAGES` pool sizes init's own bootstrap footprint;
/// ktest additionally maps the framebuffer and serial MMIO and runs the
/// `mem_map` suite against this AS, so it needs a modest top-up. Source the
/// slabs from spare RAM caps — every inherited RAM cap except `memory_base`,
/// which `frame_pool` and the retype-heavy tests draw from. The RAM caps
/// after `memory_base` are the smaller extents (`docs/process-lifecycle.md`
/// § Kernel → init), leaving them as spares, so accumulate across several
/// augments. Best-effort: a partial top-up still helps; failures surface in the
/// tests.
///
/// An unmap without `MEM_UNMAP_RECLAIM_PTS`, and the withdrawal of an `Mmio`
/// object's mappings, leave their page tables in place, and each case maps at
/// addresses of its own, so the budget falls as the cases run. It is topped up
/// again before each tier ([`run_tiers`]), whatever the tiers before it used.
fn fund_boot_aspace_pt(info: &init_protocol::InitInfo)
{
    const TARGET_BYTES: u64 = 64 * 4096;
    const PER_AUGMENT_MAX: u64 = 64;
    const MIN_SPARE_PAGES: u64 = 16;
    if info.memory_count < 2
    {
        return;
    }
    for slot in spare_ram_slots(info)
    {
        if syscall::cap_info(info.aspace_cap, syscall_abi::CAP_INFO_ASPACE_PT_BUDGET)
            .is_ok_and(|b| b >= TARGET_BYTES)
        {
            break;
        }
        let avail_pages =
            syscall::cap_info(slot, syscall_abi::CAP_INFO_MEMORY_AVAILABLE).map_or(0, |a| a / 4096);
        if avail_pages < MIN_SPARE_PAGES
        {
            continue;
        }
        let want = avail_pages.min(PER_AUGMENT_MAX);
        // Best-effort: a refused donation leaves the budget short, and the
        // loop moves on to the next spare cap.
        let _ = syscall::pool_donate(slot, info.aspace_cap, want);
    }
}

/// The slots of every inherited RAM Memory cap after `memory_base`, the
/// spare caps the two funding steps draw on: the `memory_count` caps from
/// `memory_base` on, the first left out. A range the counts would carry past
/// `u64::MAX` ends there.
fn spare_ram_slots(info: &init_protocol::InitInfo) -> core::ops::Range<u64>
{
    info.memory_base.saturating_add(1)..info.memory_base.saturating_add(info.memory_count)
}

/// Pool pages ktest donates to its own `CSpace`, the root `CSpace` it inherits
/// as init, before it makes any capability body: the kernel seeds that
/// `CSpace` only with the slots init uses and the one arena page init spends
/// before it funds itself (`ROOT_CSPACE_BODY_PAGES`, core/kernel/src/cap/mod.rs).
/// ktest's bodies are `frame_pool`'s at most 65 permanent splits, the I/O-port
/// subdivider's splits, the binding tables on x86-64
/// (`syscall_abi::IOPORT_BINDING_TABLE_PAGES` each: the main thread's, for
/// the serial port, and, while `stress::irq_route_delete_race` runs, its
/// deleter's, for the same ports, `crate::arch::serial::grant_tx_interrupt`),
/// and each case's own splits and copies, which it deletes again. At that
/// peak 16 pages hold the two binding tables and 10 arena pages, 310 bodies
/// (`syscall_abi::CSPACE_BODIES_PER_PAGE` a page), far above the bodies it
/// needs. Bodies and binding tables draw on the same pool pages as
/// slots, so a shortfall is first absorbed by the slot pages the kernel seeds
/// for init (`ROOT_CSPACE_INIT_HEADROOM_SLOTS`), and then fails the case that
/// exhausts the pool with `OutOfMemory`.
const CSPACE_FUND_PAGES: u64 = 16;

/// Donate [`CSPACE_FUND_PAGES`] to ktest's own `CSpace` (`pool_donate`)
/// from spare RAM caps, as [`fund_boot_aspace_pt`] funds
/// the address space and for the same reason: every inherited RAM cap except
/// `memory_base`, which `frame_pool` splits and the retype-heavy cases draw
/// on. Best-effort, accumulating across several caps; it runs before
/// [`fund_boot_aspace_pt`], so the spare caps fund it first.
fn fund_own_cspace(info: &init_protocol::InitInfo)
{
    let mut left = CSPACE_FUND_PAGES;
    for slot in spare_ram_slots(info)
    {
        if left == 0
        {
            break;
        }
        let avail_pages =
            syscall::cap_info(slot, syscall_abi::CAP_INFO_MEMORY_AVAILABLE).map_or(0, |a| a / 4096);
        let want = avail_pages.min(left);
        if want == 0
        {
            continue;
        }
        // Best-effort: a refused donation leaves the fund short, and the loop
        // moves on to the next spare cap.
        if syscall::pool_donate(slot, info.cspace_cap, want).is_ok()
        {
            left = left.saturating_sub(want);
        }
    }
}

extern "C" fn run(info_ptr: u64) -> !
{
    // Read InitInfo from the kernel-mapped page.
    // SAFETY: info_ptr is a valid page-aligned virtual address mapped by the
    // kernel in Phase 9; the page contains a valid InitInfo struct.
    let info: &init_protocol::InitInfo = unsafe { &*(info_ptr as *const init_protocol::InitInfo) };

    if info.version != init_protocol::INIT_PROTOCOL_VERSION
    {
        // Version mismatch: kernel and ktest disagree on InitInfo layout.
        // Cannot log (serial not initialised yet). Halt immediately.
        halt();
    }

    // Before any mapping of ktest's: the count holds only the boot's syncs.
    BOOT_ICACHE_SYNCS.store(
        syscall::system_info(syscall_abi::SystemInfoType::InstructionCacheSyncs as u64)
            .unwrap_or(BOOT_ICACHE_SYNCS_UNREAD),
        Ordering::Relaxed,
    );

    // Fund ktest's own CSpace's body arena before the first derive or port
    // binding (the I/O-port ranges and `serial::init` below), and before
    // the address-space top-up, so the spare caps fund the CSpace first.
    fund_own_cspace(info);

    // Fund extra PT growth budget on ktest's own (boot) AddressSpace before
    // anything maps MMIO into it (serial/framebuffer below, the hw::mmio_map
    // aperture later). Must precede `serial::init`/`framebuffer::init`.
    fund_boot_aspace_pt(info);

    // Seed the I/O port ranges (x86-64) with the root IoPort cap so
    // `serial::init` and `arch::shutdown` can each derive only the ports
    // they need instead of binding the full 64K range.
    arch::init_io_ports(info);

    // Initialise direct serial output before any logging.
    // SAFETY: called once, single-threaded, InitInfo is valid.
    unsafe { serial::init(info, info.aspace_cap, info.thread_cap) };

    // Initialise framebuffer output (best-effort; no-op if unavailable).
    // SAFETY: called once, single-threaded, InitInfo is valid.
    unsafe { framebuffer::init(info, info.aspace_cap) };

    log("starting");

    let aspace_cap = info.aspace_cap;
    SELF_ASPACE.store(aspace_cap, Ordering::Release);

    // Initialize the frame pool before running tests. Tests consume Memory caps
    // via splits; without pooling, resources are exhausted after ~10 tests.
    // SAFETY: Called once before any tests run; no concurrent access yet.
    unsafe {
        frame_pool::init(info);
    }
    let ipc_buf = map_ipc_buffer(aspace_cap);

    let ctx = TestContext {
        aspace_cap,
        cspace_cap: info.cspace_cap,
        thread_cap: info.thread_cap,
        ipc_buf,
        memory_base: info.memory_base,
        sbi_control_cap: info.sbi_control_cap,
        sched_control_cap: info.sched_control_cap,
        entropy_control_cap: init_info::descriptors(info)
            .iter()
            .find(|d| d.cap_type == init_protocol::CapType::EntropyControl)
            .map_or(0, |d| d.slot),
        pmu_control_cap: init_info::descriptors(info)
            .iter()
            .find(|d| d.cap_type == init_protocol::CapType::PmuControl)
            .map_or(0, |d| d.slot),
        kernel_log_cap: init_info::descriptors(info)
            .iter()
            .find(|d| d.cap_type == init_protocol::CapType::KernelLog)
            .map_or(0, |d| d.slot),
        init_info_va: info_ptr,
    };

    // From here the kernel's routine lines are records ktest writes before
    // each of its own (`klog`).
    klog::attach(ctx.kernel_log_cap);

    let config = cmdline::KtestConfig::BUILT;
    if let Some(selection) = config.selection
    {
        // Streamed, since a list of prefixes can outrun a `Line`.
        // The channels take every write, so the write cannot fail.
        log_with(|out| {
            let _ = out.write_fmt(format_args!("selection {selection}"));
        });
    }

    run_tiers(&ctx, info, &config);

    let all_passed = report(&config);

    // ── Shutdown ─────────────────────────────────────────────────────────────
    let should_shutdown = match config.shutdown_policy
    {
        cmdline::ShutdownPolicy::Always => true,
        cmdline::ShutdownPolicy::Pass => all_passed,
        cmdline::ShutdownPolicy::Never => false,
    };

    if should_shutdown
    {
        if config.timeout_secs > 0
        {
            log_u64("shutdown in ", u64::from(config.timeout_secs));
            wait_seconds(config.timeout_secs);
        }

        log("shutdown");
        // Brief unconditional wait so the terminal-marker lines (the
        // `ALL TESTS PASSED` / `SOME TESTS FAILED` line and
        // the `shutdown` line above) have time to drain through
        // QEMU's chardev backend before the shutdown port write tears
        // the VM down. On slow TCG hosts (CI runners with QEMU stdio
        // chardev) the chardev's last-buffer flush is not synchronous
        // with the VM exit, and without this delay `run --runs`'s
        // pass-marker regex intermittently misses the terminal line.
        // 100 ms is much more than the chardev's typical flush latency;
        // the operator-set `KtestConfig::DEFAULT.timeout_secs` wait (zero by
        // default) is separate and precedes it.
        wait_us(100_000);
        arch::shutdown(info);

        // The shutdown could not be issued; fall through to thread_exit.
        log("shutdown failed, exiting harness thread");
    }

    syscall::thread_exit()
}

/// Run the tiers `config` turns on, in their order: 1, 2, S, 3, then I, which
/// follows Tier 3 so that no benchmark's count depends on it.
fn run_tiers(ctx: &TestContext, info: &init_protocol::InitInfo, config: &cmdline::KtestConfig)
{
    // A tier starts with the whole budget of page tables, and the log says what
    // the tiers before it left.
    let begin = |title: &str| {
        let left = syscall::cap_info(ctx.aspace_cap, syscall_abi::CAP_INFO_ASPACE_PT_BUDGET)
            .map_or(0, |bytes| bytes / 4096);
        log(title);
        log_u64("page-table pages left=", left);
        fund_boot_aspace_pt(info);
    };

    // ── Tier 1: per-syscall isolation ─────────────────────────────────────────
    if config.run_unit
    {
        begin("--- Tier 1: syscall isolation ---");
        unit::run_all(ctx);
    }

    // ── Tier 2: cross-subsystem integration ───────────────────────────────────
    if config.run_integration
    {
        begin("--- Tier 2: integration ---");
        integration::run_all(ctx);
    }

    // ── Tier S: stress tests ─────────────────────────────────────────────────
    if config.run_stress
    {
        begin("--- Tier S: stress ---");
        stress::run_all(ctx);
    }

    // ── Tier 3: benchmarks ────────────────────────────────────────────────────
    if config.run_bench
    {
        begin("--- Tier 3: benchmarks ---");
        bench::run_all(ctx, config.bench_iters);
    }

    // ── Tier I: instruction counts under icount ───────────────────────────────
    if config.run_icount
    {
        begin("--- Tier I: instruction counts under icount ---");
        icount::run_all(ctx);
    }
}

/// Log the run's summary, the pass and fail counts, then its terminal marker
/// (docs/testing.md § Reporting marker), and return whether the run passed: no
/// test failed and, in a focused build, the selection ran a test.
fn report(config: &cmdline::KtestConfig) -> bool
{
    let passed = PASS_COUNT.load(Ordering::Relaxed);
    let failed = FAIL_COUNT.load(Ordering::Relaxed);
    log_u64("passed=", passed as u64);
    log_u64("failed=", failed as u64);
    // A selection that ran no test is a failed run, so a mistyped prefix
    // cannot pass.
    let unmatched = config.selection.is_some() && passed == 0 && failed == 0;
    if unmatched
    {
        log("selection matched no test");
    }
    let all_passed = failed == 0 && !unmatched;
    if !all_passed
    {
        log("SOME TESTS FAILED");
    }
    else if config.selection.is_some()
    {
        // A focused run never prints the full run's pass marker.
        log("SELECTED TESTS PASSED");
    }
    else
    {
        log("ALL TESTS PASSED");
    }
    all_passed
}

// ── Utilities ─────────────────────────────────────────────────────────────────

/// Capacity of one composed log line in bytes, the prefix apart; a longer
/// line is cut at a character boundary.
const LINE_BYTES: usize = 128;

/// A log line composed on the stack (ktest has no heap): a `fmt::Write`
/// target that keeps what fits in [`LINE_BYTES`], cut at a character
/// boundary, and drops the rest.
pub struct Line
{
    buf: [u8; LINE_BYTES],
    len: usize,
}

impl Line
{
    /// An empty line.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            buf: [0u8; LINE_BYTES],
            len: 0,
        }
    }

    /// The text written so far.
    #[must_use]
    pub fn as_str(&self) -> &str
    {
        // `write_str` stores whole characters only, so the prefix is UTF-8.
        self.buf
            .get(..self.len)
            .and_then(|bytes| core::str::from_utf8(bytes).ok())
            .unwrap_or("?")
    }
}

impl Default for Line
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl core::fmt::Write for Line
{
    fn write_str(&mut self, s: &str) -> core::fmt::Result
    {
        let Some(room) = self.buf.get_mut(self.len..)
        else
        {
            return Ok(());
        };
        let mut n = s.len().min(room.len());
        while !s.is_char_boundary(n)
        {
            n = n.saturating_sub(1);
        }
        if let (Some(dst), Some(src)) = (room.get_mut(..n), s.as_bytes().get(..n))
        {
            dst.copy_from_slice(src);
            self.len = self.len.saturating_add(n);
        }
        Ok(())
    }
}

/// The name ktest's own lines carry in their prefix.
const KTEST_NAME: &str = "ktest";

/// Write the prefix of one of ktest's own lines, stamped `us`, to all output
/// channels in one write: `[    S.UUUUUU] INFO   [ktest] `, the shape every
/// console line takes (`console_prefix::Prefix`). Every line of a test
/// harness is at info (docs/coding-standards.md § Log Messages). `us` is
/// microseconds since kernel timer init: `SYS_SYSTEM_INFO(ElapsedUs)` for
/// ktest's own line.
fn write_prefix(us: u64)
{
    let mut line = Line::new();
    // `Line` cuts rather than fails, and the prefix fits it.
    let _ = core::fmt::Write::write_fmt(
        &mut line,
        format_args!(
            "{}",
            console_prefix::Prefix {
                us: Some(us),
                level: ipc::stream_labels::LEVEL_INFO,
                name: KTEST_NAME,
            }
        ),
    );
    serial::write_str(line.as_str());
    framebuffer::write_str(line.as_str());
}

/// Write a string to all available output channels (serial + framebuffer).
///
/// Each line opens with ktest's prefix ([`write_prefix`]).
/// Each channel is best-effort: no-op if its initialisation
/// failed. The kernel log's records are written first ([`klog::drain`]).
#[inline]
pub fn log(msg: &str)
{
    klog::drain();
    write_prefix(elapsed_us());
    serial::write_str(msg);
    serial::write_byte(b'\n');
    framebuffer::write_str(msg);
    framebuffer::newline();
}

/// Log the line `args` formats, composed in a [`Line`] (no heap) and cut at
/// [`LINE_BYTES`].
pub fn log_args(args: core::fmt::Arguments<'_>)
{
    let mut line = Line::new();
    // `Line` cuts rather than fails, so the write cannot fail.
    let _ = core::fmt::Write::write_fmt(&mut line, args);
    log(line.as_str());
}

/// The output channels (serial and framebuffer) as one `fmt::Write` sink
/// that takes text of any length.
struct Channels;

impl core::fmt::Write for Channels
{
    fn write_str(&mut self, s: &str) -> core::fmt::Result
    {
        serial::write_str(s);
        framebuffer::write_str(s);
        Ok(())
    }
}

/// Log the line `write` writes, streamed to the output channels as it is
/// written, so no length cut applies (a [`Line`] cuts at [`LINE_BYTES`]).
/// The line takes the prefix and the line end [`log`] gives it.
pub fn log_with<R>(write: impl FnOnce(&mut dyn core::fmt::Write) -> R) -> R
{
    klog::drain();
    write_prefix(elapsed_us());
    let result = write(&mut Channels);
    serial::write_byte(b'\n');
    framebuffer::newline();
    result
}

/// Write the line `args` formats with ktest's prefix stamped `us`, streamed to the
/// output channels, and without draining the kernel log: for a line of
/// ktest's own that [`klog::drain`] writes.
fn log_line_at(us: u64, args: core::fmt::Arguments<'_>)
{
    write_prefix(us);
    let _ = core::fmt::Write::write_fmt(&mut Channels, args);
    serial::write_byte(b'\n');
    framebuffer::newline();
}

/// Write the line `args` formats after `prefix` in place of ktest's own
/// prefix, streamed to the output channels, without draining the kernel
/// log: a kernel log record, which [`klog::drain`] writes in the shape the
/// kernel writes its own lines in.
pub fn log_prefixed_line(prefix: console_prefix::Prefix<'_>, args: core::fmt::Arguments<'_>)
{
    let _ = core::fmt::Write::write_fmt(&mut Channels, format_args!("{prefix}{args}"));
    serial::write_byte(b'\n');
    framebuffer::newline();
}

/// [`log_line_at`] with the current time.
pub fn log_line_raw(args: core::fmt::Arguments<'_>)
{
    log_line_at(elapsed_us(), args);
}

/// Log a decimal `u64` value prefixed by a static string.
pub fn log_u64(prefix: &str, value: u64)
{
    log_args(format_args!("{prefix}{value}"));
}

/// Log a kernel version packed as a `u64` in `MAJOR.MINOR.PATCH` encoding.
///
/// Prints `prefix` followed by `"vMAJOR.MINOR.PATCH"` (e.g. `"v0.0.1"`).
/// Uses the same shift/mask encoding as `syscall_abi::KERNEL_VERSION`:
/// `major = ver >> 32`, `minor = (ver >> 16) & 0xFFFF`, `patch = ver & 0xFFFF`.
pub fn log_version(prefix: &str, ver: u64)
{
    let major = ver >> 32;
    let minor = (ver >> 16) & 0xFFFF;
    let patch = ver & 0xFFFF;
    log_args(format_args!("{prefix}v{major}.{minor}.{patch}"));
}

/// `SYS_SYSTEM_INFO(ElapsedUs)`, microseconds since kernel timer init; 0 if
/// the query fails. A failed query prints a zero timestamp; in `wait_us` a
/// failed sample cuts a running wait short (the elapsed difference wraps),
/// and a clock that reads 0 throughout makes the wait never return.
fn elapsed_us() -> u64
{
    syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// Wait for `secs` seconds using the kernel timer via `system_info(ElapsedUs)`.
///
/// Sleeps between polls so the scheduler can run other threads.
fn wait_seconds(secs: u32)
{
    wait_us(u64::from(secs).saturating_mul(1_000_000));
}

/// Block until `target_us` microseconds of `ElapsedUs` have passed since
/// the call. Sleeps between polls so lower-priority threads make progress
/// (the harness runs at `INIT_PRIORITY`; a yield would not cede the CPU
/// to them).
fn wait_us(target_us: u64)
{
    let start = elapsed_us();
    loop
    {
        let now = elapsed_us();
        if now.wrapping_sub(start) >= target_us
        {
            break;
        }
        klog::drain();
        let _ = syscall::thread_sleep(1);
    }
}

/// Bind `thread`'s fault handler to `endpoint` so its fault messages carry
/// `badge`.
///
/// The kernel stamps a fault with the derivation badge of the bound Endpoint
/// cap (docs/fault-handling.md § Security), so this binds a cap derived from
/// `endpoint` with `badge` attached, then deletes that cap: the binding holds
/// its own reference on the endpoint object and the badge it was bound with.
/// The derived cap carries the Send right alone: a binding needs no Receive one.
///
/// # Errors
/// The failing syscall's error code.
pub fn bind_fault_handler(thread: u64, endpoint: u64, badge: u64) -> Result<(), i64>
{
    bind_fault_handler_classes(thread, endpoint, badge, syscall_abi::FAULT_CLASS_ALL)
}

/// [`bind_fault_handler`] for the fault classes `classes` selects (a
/// `fault_class_mask`), leaving the other classes' bindings as they are.
///
/// # Errors
/// As for [`bind_fault_handler`]; `InvalidArgument` also for a refused mask.
pub fn bind_fault_handler_classes(
    thread: u64,
    endpoint: u64,
    badge: u64,
    classes: u64,
) -> Result<(), i64>
{
    let badged = syscall::cap_derive_badge(endpoint, syscall_abi::RIGHTS_EP_SEND, badge)?;
    let bound = syscall::thread_set_fault_handler(thread, badged, classes);
    let deleted = syscall::cap_delete(badged);
    bound.and(deleted)
}

/// Size of an idle or thread kernel stack, for the stack-depth cells: a mirror
/// of the kernel-private `KERNEL_STACK_PAGES` (4) pages, listed under
/// docs/limits.md § Cross-Cutting Findings, Unpinned couplings.
pub const KERNEL_STACK_BYTES: u64 = 4 * syscall_abi::PAGE_SIZE;

/// Member capacity of the wait sets the cells create (`SYS_CAP_CREATE`
/// arg1); every cell adds fewer members than this, except the ones that size
/// their own set to test the capacity.
pub const WS_CAPACITY: u32 = 16;

/// The widest CPU count at which ktest's wall-clock bounds and budgets apply
/// as written. Past it a boot is an oversubscribed boundary run, where every
/// cross-CPU handoff waits for a host core, so a step's latency grows with
/// the width; see core/ktest/README.md § Tier S for the scaling rule and its
/// intent.
pub const UNSCALED_CPUS: u64 = 16;

/// `base`, a wall-clock bound or budget whose expiry fails a test (in any
/// unit), multiplied by the width's oversubscription factor `cpus /
/// UNSCALED_CPUS` past [`UNSCALED_CPUS`] CPUs, so it still separates a slow
/// step from a stuck or wrong one; `base` as written up to
/// [`UNSCALED_CPUS`] CPUs, or when the CPU count cannot be read.
#[must_use]
pub fn scaled_bound(base: u64) -> u64
{
    let cpus = syscall::system_info(syscall_abi::SystemInfoType::CpuCount as u64).unwrap_or(1);
    base.saturating_mul((cpus / UNSCALED_CPUS).max(1))
}

/// [`scaled_bound`] for a bound counted in 1 ms polls, the `u32` that
/// [`spawn::wait_until_exited`] and [`spawn::wait_memory_baseline`] take:
/// `base` stretched the same way, saturating at `u32::MAX`.
#[must_use]
pub fn scaled_polls(base: u32) -> u32
{
    u32::try_from(scaled_bound(u64::from(base))).unwrap_or(u32::MAX)
}

/// Spin forever. Used for fatal errors where ktest cannot continue.
pub fn halt() -> !
{
    loop
    {
        core::hint::spin_loop();
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> !
{
    // On x86-64 only the main thread, and a thread
    // `crate::arch::serial::grant_tx_interrupt` has bound, hold the COM1
    // I/O-port binding, so any other child that called log would fault on
    // outb. The handler cannot tell the main thread from a child, so it exits
    // the thread without logging on every architecture.
    syscall::thread_exit()
}
