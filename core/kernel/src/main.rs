// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/main.rs

//! Seraph microkernel — kernel entry point.
//!
//! Receives control from the bootloader after page tables are installed and
//! UEFI boot services have exited. See `core/boot/docs/kernel-handoff.md` for the
//! CPU-state contract and the `abi/boot-protocol` crate for the `BootInfo`
//! layout.
//!
//! Runs boot phases 0 to 9 as `core/kernel/docs/initialization.md` defines them
//! (`kernel_entry` through the boot-stack rebase, then `kernel_entry_post_rebase`),
//! ending in `sched::enter`.

#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]
// `UnsafeCell::as_mut_unchecked` (sched/run_queue.rs) is stable on the
// toolchain the tree pins and unstable on the nightly of the pinned Kani
// release, which the bounded proofs build on (docs/build-system.md
// § Toolchain); removed once that nightly has it stable.
#![cfg_attr(kani, feature(unsafe_cell_access))]
#![cfg_attr(
    test,
    expect(
        dead_code,
        unused_imports,
        unused_variables,
        reason = "the host test build compiles every kernel module but not the entry points that \
                  reach them (`kernel_entry`, the trap and syscall paths, which are \
                  `cfg(not(test))`), so the code only those paths use is unused in that build \
                  alone; the target builds lint it"
    )
)]

#[cfg(not(test))]
use core::panic::PanicInfo;
#[cfg(not(test))]
use core::sync::atomic::{AtomicU32, Ordering};

// ── Linker script ─────────────────────────────────────────────────────────────

// The linker script `cargo xtask build` passes to the kernel's link (`-T`),
// made an input of this crate: Cargo judges a build current by the content of
// the files rustc read, so a change to the script rebuilds and relinks the
// kernel (docs/build-system.md § Custom Targets). Nothing reads the bytes.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
const _: &[u8] = include_bytes!("../linker/x86_64.ld");
#[cfg(all(target_os = "none", target_arch = "riscv64"))]
const _: &[u8] = include_bytes!("../linker/riscv64.ld");

// ── AP ready counter ──────────────────────────────────────────────────────────

/// Number of APs that have completed SMP startup and are online.
///
/// Incremented by each AP in `kernel_entry_ap` just before entering the idle
/// loop. The BSP spins on this counter after sending SIPIs to wait for all APs
/// to come online before entering the scheduler.
#[cfg(not(test))]
static APS_READY: AtomicU32 = AtomicU32::new(0);

/// Time one AP may take, from its start request to its `APS_READY` increment,
/// before the BSP halts the boot naming it. A healthy AP answers in
/// milliseconds; the budget covers a host that runs the guest's vCPUs at 32x
/// oversubscription (a 512-vCPU guest on a 16-core host), where every step of
/// the AP's bringup waits for a host core. It bounds no capacity.
#[cfg(not(test))]
const AP_ONLINE_BUDGET_US: u64 = 10_000_000;

/// [`mm::PAGE_SIZE`] as a `u64`, for physical and virtual address arithmetic.
#[cfg(not(test))]
const PAGE_BYTES: u64 = mm::PAGE_SIZE as u64;

/// The in-page offset bits of an address.
#[cfg(not(test))]
const PAGE_MASK: u64 = PAGE_BYTES - 1;

/// Bytes of one kernel stack, [`sched::KERNEL_STACK_PAGES`] pages.
#[cfg(not(test))]
const KERNEL_STACK_BYTES: u64 = (sched::KERNEL_STACK_PAGES * mm::PAGE_SIZE) as u64;

use boot_protocol::BootInfo;

// The kernel is soft-float: no kernel path touches the FPU, SIMD or vector
// registers, which hold a user thread's state from its switch-out save to the
// next switch-in (`sched::fpu_switch`), so a kernel or idle thread can run
// between the two without saving them. The kernel targets disable those units
// (`xtask/targets/`); a target that enabled them fails the build here. Host
// builds (tests, proofs) run no kernel thread on the hardware.
#[cfg(all(
    not(any(test, kani)),
    target_arch = "x86_64",
    any(
        target_feature = "sse",
        target_feature = "sse2",
        target_feature = "avx"
    )
))]
compile_error!("the kernel must be built soft-float: its target enables SSE or AVX");
#[cfg(all(
    not(any(test, kani)),
    target_arch = "riscv64",
    any(target_feature = "f", target_feature = "d", target_feature = "v")
))]
compile_error!("the kernel must be built soft-float: its target enables F, D or V");

mod ap_step;
mod arch;
mod bounded_wait;
mod cap;
mod clock;
mod console;
mod cpu_mask;
mod entropy;
mod framebuffer;
mod ipc;
pub mod irq;
mod klog;
mod mm;
mod numa;
mod percpu;
mod perfmon;
mod platform;
mod sched;
mod stack_depth;
mod sync;
mod syscall;
mod topology;
mod uaccess;
mod validate;

/// Report the KASLR layout at Phase 1.
///
/// Two framebuffer-safe status lines (image and direct map; no addresses — the
/// console mirrors to the framebuffer, which is handed to userspace) plus, on
/// the serial-only path, the slide and bases the operator needs for
/// `add-symbol-file` / `addr2line` against a slid kernel. The bases go only
/// through `kprintln_serial!`, never `kprintln!`
/// (`core/kernel/docs/cross-boundary-disclosure.md` § Kernel console
/// diagnostics).
#[cfg(not(test))]
fn report_kaslr(flags: u32, image_base: u64, dm_base: u64)
{
    use boot_protocol::{
        KASLR_DISABLED_BY_KNOB, KASLR_DM_RANDOMIZED, KASLR_DM_WINDOW_LIMITED,
        KASLR_ENTROPY_DTB_SEED, KASLR_ENTROPY_FW_RNG, KASLR_IMAGE_RANDOMIZED,
    };

    let source = if flags & KASLR_ENTROPY_FW_RNG != 0
    {
        "fw-rng"
    }
    else if flags & KASLR_ENTROPY_DTB_SEED != 0
    {
        "dtb-seed"
    }
    else
    {
        "none"
    };

    if flags & KASLR_DISABLED_BY_KNOB != 0
    {
        kprintln!(notice: "kaslr: disabled by knob");
    }
    else if flags & KASLR_IMAGE_RANDOMIZED != 0
    {
        kprintln!("kaslr: image randomized, entropy={source}");
    }
    else if flags & (KASLR_ENTROPY_FW_RNG | KASLR_ENTROPY_DTB_SEED) != 0
    {
        kprintln!(warn: "kaslr: image at link base, reason=fixed-image entropy={source}");
    }
    else
    {
        kprintln!(warn: "kaslr: image at link base, reason=no-entropy");
    }

    if flags & KASLR_DM_RANDOMIZED != 0
    {
        kprintln!("kaslr: direct map randomized");
    }
    else if flags & KASLR_DM_WINDOW_LIMITED != 0
    {
        kprintln!(warn: "kaslr: direct map at mode base, reason=window-limited");
    }
    else
    {
        kprintln!("kaslr: direct map at mode base");
    }

    // Serial-only: the actual secrets, for the debug/symbolization workflow.
    let link_base = boot_protocol::layout::KERNEL_LINK_BASE;
    let slide = image_base.wrapping_sub(link_base);
    kprintln_serial!("kaslr: slide={slide:#x} image_base={image_base:#x} dm_base={dm_base:#x}");
}

/// Test-build stub.
#[cfg(test)]
fn report_kaslr(_flags: u32, _image_base: u64, _dm_base: u64) {}

/// Kernel entry point.
///
/// Called by the bootloader with CPU state per `core/boot/docs/kernel-handoff.md`.
/// `boot_info` is the physical address of a populated [`BootInfo`] structure,
/// accessible before the kernel's own page tables are established because the
/// bootloader identity-maps the `BootInfo` region.
#[expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "boot_info is validated (null + alignment) before deref; the function is \
              `extern \"C\"` and cannot be marked unsafe per the ABI contract"
)]
#[unsafe(no_mangle)]
pub extern "C" fn kernel_entry(boot_info: *const BootInfo) -> !
{
    // First: the handoff stack's span is derived from the entry stack pointer
    // (`stack_depth::record_handoff_stack`).
    #[cfg(not(test))]
    stack_depth::note_boot_entry(arch::current::cpu::current_stack_pointer());

    // ── Phase 0: validate BootInfo ──────────────────────────────────────────
    // Pre-console. On failure the kernel halts silently; no output is possible
    // yet. GDB can distinguish this halt from a successful boot by checking
    // whether execution reaches the Phase 1 console init below.
    //
    // SAFETY: validate_boot_info checks null and alignment before dereferencing.
    if !unsafe { validate::validate_boot_info(boot_info) }
    {
        arch::current::cpu::halt_loop();
    }

    // SAFETY: validate_boot_info confirmed non-null, aligned, and readable.
    let info = unsafe { &*boot_info };

    // Publish the paging mode the bootloader activated (recovered from the
    // translation registers, not BootInfo) and the KASLR-chosen direct-map
    // base before any consumer of the VA layout runs. Halts on a base
    // outside the active mode's kernel half.
    arch::current::paging::init_paging_mode(info);

    // Copy all fields needed beyond Phase 3 out of BootInfo now, while the
    // identity mapping is still live. After Phase 3 activates the kernel page
    // tables, the physical address in `info` is no longer mapped.
    // The CPU ids stay in the bootloader's pages, read through the direct map
    // after Phase 3 (`boot_cpu_ids`); only their count is copied.
    let boot_cpu_count = info.cpu_count.max(1);
    let trampoline_pa = info.ap_trampoline_page;
    let init_image = info.init_image; // InitImage is Copy
    // KASLR: copy the status flags and the slid/randomized bases out of the
    // donated BootInfo page before Phase 5 scrubs the two base fields. The
    // bases are secrets, so they only ever reach the serial-only console.
    let kaslr_flags = info.kaslr_flags;
    let kaslr_image_base = info.kernel_virtual_base;
    let kaslr_dm_base = info.direct_map_base;
    // VMGENID GUID address: accept only when the 16-byte read stays inside
    // the physical span the direct map will cover (the Phase-0 validator
    // checks the protocol version, not this field).
    let vmgenid_paddr = match info.vmgenid_paddr.checked_add(16)
    {
        Some(end)
            if info.vmgenid_paddr != 0 && end <= mm::paging::compute_max_physical_address(info) =>
        {
            info.vmgenid_paddr
        }
        _ => 0,
    };

    // ── Phase 1: early console ──────────────────────────────────────────────
    // SAFETY: called exactly once, from the single kernel boot thread, after
    // Phase 0 confirmed boot_info is valid; boot_info pointer from bootloader
    // validated at kernel entry.
    unsafe {
        console::init(info);
    }

    // Decode KERNEL_VERSION — the same constant the SYS_SYSTEM_INFO syscall returns —
    // so the banner and the queryable version are guaranteed to stay in sync.
    let kver = ::syscall::KERNEL_VERSION;
    let (kmaj, kmin, kpat) = (kver >> 32, (kver >> 16) & 0xFFFF, kver & 0xFFFF);
    // log-lint: allow(capitalised) the banner xtask/src/timing.rs matches
    kprintln!(
        "Seraph kernel v{}.{}.{} ({})",
        kmaj,
        kmin,
        kpat,
        arch::current::ARCH_NAME
    );
    kprintln!("boot protocol v{}", info.version);
    report_kaslr(kaslr_flags, kaslr_image_base, kaslr_dm_base);

    // Platform feature-gate: refuse hardware missing a required baseline
    // feature with a clear diagnostic, before any subsystem that assumes the
    // baseline runs. See docs/platform-requirements.md.
    // SAFETY: ring 0 / S-mode early-boot phase; console is live; called once.
    unsafe {
        arch::current::cpu::verify_baseline();
    }
    // Run the boot CPU on the kernel's own segment descriptors (x86-64: the
    // BSP's GDT without its TSS, which Phase 5 adds; riscv64: no-op), so the
    // `#GP` a fault-tolerant MSR access of the step below recovers from is
    // delivered through a code-segment descriptor the kernel maps: the
    // firmware's GDT lies in memory the kernel's page tables do not map.
    // SAFETY: ring 0 / S-mode on the boot CPU, once, from the single boot
    // thread, before Phase 5's `interrupts::init` loads the full GDT.
    unsafe {
        arch::current::gdt::load_boot_segments();
    }
    // Log the CPU's transient-execution vulnerability table, select and
    // publish the controls it calls for, and set the boot CPU's per-CPU ones
    // (core/kernel/docs/transient-execution.md).
    // SAFETY: ring 0 / S-mode on the boot CPU, once, on the kernel's segment
    // descriptors (above), with interrupts disabled and shadow stacks not yet
    // enabled (Phase 5).
    unsafe {
        arch::current::speculation::select_mitigations();
    }
    // SAFETY: ring 0 / S-mode on the boot CPU, on the kernel's segment
    // descriptors (above), after `select_mitigations`, with interrupts disabled
    // and shadow stacks not yet enabled (Phase 5).
    unsafe {
        arch::current::speculation::apply_mitigations_this_cpu();
    }
    // Hold the boot CPU to the memory types the paging encoders select
    // (x86-64: IA32_PAT; riscv64: no-op), before Phase 3 maps the
    // persistent-store region write-through.
    // SAFETY: ring 0 / S-mode on the boot CPU (index 0), once, with
    // interrupts disabled, before any leaf with PWT or PCD set is touched.
    unsafe {
        arch::current::cpu::establish_memory_types(0);
    }

    // ── Phase 2: physical memory ────────────────────────────────────────────
    // Parse the memory map and subtract reserved regions, keeping the free
    // ranges; the buddy is populated from them as the first act of Phase 3,
    // once the direct map can reach the free pages its links live in. Halts
    // with a FATAL message if no usable memory is found.
    //
    // SAFETY: single-threaded boot phase; FRAME_ALLOCATOR static mut not
    // accessed elsewhere; mutable borrow is exclusive.
    let allocator = unsafe { &mut *core::ptr::addr_of_mut!(mm::FRAME_ALLOCATOR) };
    mm::init::init_physical_memory(info);
    mm::init::print_memory_map(info);
    // Accept or refuse the persistent-store region while `info`'s pointers
    // are identity-mapped: Phase 3 maps an accepted one write-through.
    mm::pstore::accept(info, core::ptr::from_ref(info) as u64);
    // Cache `BootInfo.kernel_mmio`: Phase 3 maps the MMIO it names after the
    // identity map of `info` is gone, and later phases read the
    // bootloader-discovered bases from it instead of compile-time defaults.
    // SAFETY: single-threaded boot; called exactly once, and nothing has read
    // the cache.
    unsafe { platform::capture_kernel_mmio(info) };

    // ── Phase 3: kernel page tables ─────────────────────────────────────────
    // Replace the bootloader's minimal page tables with the kernel's own,
    // establishing the direct physical map and W^X kernel image mappings.
    //
    // Save the framebuffer physical base before the switch; `info` is a
    // physical-address reference that is no longer identity-mapped in the
    // new tables (later phases reach it through the direct map). All
    // further uses of `info` must be resolved before activate.
    let fb_phys = info.framebuffer.physical_base;
    match mm::paging::init_kernel_page_tables(info)
    {
        Ok(()) =>
        {}
        Err(mm::paging::BootTableError::NoTableCarve) =>
        {
            fatal("no free RAM range holds the page-table carve");
        }
        Err(mm::paging::BootTableError::OutOfFrames) =>
        {
            fatal("boot page-table frames exhausted");
        }
    }

    // Rebase the boot stack pointer from identity-mapped (VA == PA) to the
    // direct physical map (VA == direct_map_base() + PA). The identity mapping
    // covers only the handoff stack's window (`HANDOFF_STACK_BYTES`) and
    // retires with it; the direct map covers all physical RAM with no size
    // limit but the kernel-stack guard pages (`mm::stack_guard`), the
    // handoff stack's among them, below the stack.
    //
    // Call into the bulk of `kernel_entry` through an `#[inline(never)]`
    // boundary so LLVM cannot hoist sp-derived local-address
    // materialisations from phases 4-9 to before the rebase. Rust
    // inline asm cannot list sp as an output, so a per-call rebase would
    // continue to mislead LLVM about sp's value across the call (the
    // standard ABI promises sp is callee-saved; the rebase asm silently
    // violates that, but only the optimisation barrier of an opaque
    // function call boundary blocks the hoist that hosed PR #138's
    // riscv64 release ktest cell in CI — sepc=0xffffffff8000d972,
    // stval=0x9ddc0f58 from a stale `add s7, sp, 0x19E0`).
    //
    // SAFETY: new page tables active with direct map covering all RAM but
    // the guard page below the handoff stack. Adding the direct-map base to RSP/RBP switches to the same physical
    // frames through the direct map virtual range.
    unsafe {
        arch::current::paging::rebase_boot_stack(mm::paging::direct_map_base());
    }

    #[cfg(not(test))]
    // SAFETY: post-rebase phases consume validated boot state copied above.
    unsafe {
        kernel_entry_post_rebase(
            boot_info as u64,
            boot_cpu_count,
            trampoline_pa,
            init_image,
            vmgenid_paddr,
            fb_phys,
            allocator,
        )
    }

    // Test-mode divergence: kernel_entry is never called in host tests, but
    // the function must type-check as returning `!`.
    #[cfg(test)]
    arch::current::cpu::halt_loop()
}

/// The CPU ids `BootInfo` lists, `cpu_ids[..count]`, read in place through the
/// direct map: the BSP's first, then the APs'.
///
/// # Safety
/// Phase 3 has completed (the direct map is active), `boot_info_phys` is the
/// `BootInfo` Phase 0 validated, neither its page nor the CPU-id pages its
/// `cpu_ids` names (a reclaim range of their own) are yet scrubbed by Phase 9's
/// `cap::scrub_reclaim_ranges`, and nothing writes the ids while the slice
/// lives. `count` is the producer's `cpu_count`, at most `MAX_CPUS` by the
/// boot protocol's contract; the slice is clamped to `MAX_CPUS` in any case.
/// Phase 0 confirmed the array lies below the RAM ceiling, so the direct map
/// reaches it.
#[cfg(not(test))]
unsafe fn boot_cpu_ids(boot_info_phys: u64, count: u32) -> &'static [u32]
{
    let bi = mm::paging::phys_to_virt(boot_info_phys) as *const BootInfo;
    // SAFETY: caller contract; reads the one pointer field of the page.
    let ids_phys = unsafe { (*bi).cpu_ids } as u64;
    let len = (count as usize).min(boot_protocol::MAX_CPUS);
    // SAFETY: caller contract and Phase 0's check: `len` u32s at `ids_phys`
    // lie in RAM the direct map covers, and nothing writes them.
    unsafe { core::slice::from_raw_parts(mm::paging::phys_to_virt(ids_phys) as *const u32, len) }
}

/// The NUMA block `BootInfo` carries, read in place through the direct map.
///
/// # Safety
/// Phase 3 has completed (the direct map is active), and `boot_info_phys` is
/// the `BootInfo` Phase 0 validated, its page not yet scrubbed by Phase 9's
/// `cap::scrub_reclaim_ranges`.
#[cfg(not(test))]
unsafe fn boot_numa(boot_info_phys: u64) -> boot_protocol::NumaInfo
{
    let bi = mm::paging::phys_to_virt(boot_info_phys) as *const BootInfo;
    // SAFETY: caller contract; reads the one field of the page.
    unsafe { (*bi).numa }
}

/// Continuation of [`kernel_entry`] after the boot-stack rebase.
///
/// `#[inline(never)]` is load-bearing: see the comment in `kernel_entry`
/// at the rebase site. The body runs phase-3 console rebasing through
/// phase-9 `init` launch and the scheduler hand-off.
///
/// # Safety
/// Phases 0 to 3 have completed: `boot_info_phys` was validated in Phase 0,
/// the kernel page tables and the direct physical map are active, and the
/// boot stack has been rebased onto them. The `BootInfo`-derived arguments
/// were copied or validated from that `BootInfo` before Phase 3; `allocator`
/// is the frame allocator, still empty, whose Phase-2 free ranges this
/// function adds before anything allocates. Called exactly once,
/// from the boot thread, and never returns.
#[expect(
    clippy::too_many_lines,
    reason = "the single boot sequence that `kernel_entry` begins, continued; splitting it would \
              obscure the sequential phase structure without reducing actual complexity"
)]
#[expect(
    clippy::similar_names,
    reason = "boot_cpu_count/boot_info_phys name the BootInfo fields they come from; the shared \
              prefix keeps that provenance visible"
)]
#[expect(
    clippy::cast_possible_truncation,
    reason = "every usize -> u32 cast is of a bounded value: cpu_idx < boot_cpu_count (a u32); \
              seg_count is segment_count (a u32) widened; desc_count and info_pages are bounded by \
              the InitInfo region ceiling Phase 7 enforces (init_protocol::INIT_INFO_MAX_PAGES, \
              fatal past it); size_of::<InitInfo>() and STACK_PAGES are small constants; the u64 \
              -> usize cast of the save-area byte count is lossless because usize is 64 bits on \
              every target"
)]
#[expect(
    clippy::large_types_passed_by_value,
    reason = "init_image (304 B) crosses the by-value/by-reference threshold. The \
              `#[inline(never)]` boundary is what defeats the cross-rebase hoist; the by-value \
              signature is incidental — the ABI passes it via hidden-pointer and emits an explicit \
              memcpy into the callee's stack frame either way. Single boot-path copy; nothing on \
              the hot path"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "the lint's estimate sums every local of the inlined phases, init's \
              `ThreadControlBlock` value (over 1 KiB) and `init_image` (304 B) among them, with no \
              overlap; the compiled frame is far smaller, and on riscv64 `cargo xtask build` \
              checks it against the kernel frame bound (docs/coding-standards.md § Kernel Stack \
              Frames); it runs on the 64 KiB boot handoff stack, whose measured boot peak is \
              stated at `HANDOFF_STACK_BYTES`"
)]
#[cfg(not(test))]
#[inline(never)]
unsafe fn kernel_entry_post_rebase(
    boot_info_phys: u64,
    boot_cpu_count: u32,
    trampoline_pa: u64,
    init_image: boot_protocol::InitImage,
    vmgenid_paddr: u64,
    fb_phys: u64,
    allocator: &'static mut mm::buddy::BuddyAllocator,
) -> !
{
    // Rebase MMIO-based console devices to the direct physical map.
    // On RISC-V the UART is MMIO and must be accessed via the direct map after
    // the page table switch; on x86-64 the UART is I/O-mapped (no-op).
    let uart_phys = arch::current::console::uart_phys_base();
    if uart_phys != 0
    {
        // SAFETY: the single boot thread; kernel page tables active with the
        // direct physical map covering all RAM but the handoff stack's guard
        // page, and the UART MMIO region.
        unsafe { arch::current::console::rebase_serial(mm::paging::phys_to_virt(uart_phys)) };
    }
    // SAFETY: init_kernel_page_tables returned successfully in Phase 3 and the
    // direct physical map is active; framebuffer physical base from validated
    // BootInfo.
    unsafe { console::rebase_framebuffer(fb_phys) };

    // Populate the buddy allocator from the Phase-2 free ranges, less the
    // device tree blob; nothing allocates before this
    // (core/kernel/docs/initialization.md § Phase 3).
    // SAFETY: the single boot thread, once, after Phase 2 and with the direct
    // map over all RAM but the handoff stack's guard page, which is no free
    // range, active; `allocator` is empty.
    unsafe { mm::init::populate_buddy(allocator) };
    kprintln!(
        "buddy allocator: {} free pages",
        allocator.free_page_count()
    );

    // ── Phase 4: typed-memory cap surface ────────────────────────────────────
    // The kernel does not run a `GlobalAlloc`; every kernel-object body is
    // sourced from a Memory cap via `crate::cap::retype` (caller-supplied at
    // userspace `cap_create_*` boundaries; SEED-backed at boot time; and,
    // for split-derived and copied range wrappers, chunks of the receiving
    // CSpace's pool). Phase 4 carries no setup cost — the typed-
    // memory machinery is ready as soon as `SEED_MEMORY` is installed in
    // Phase 7.
    //
    // Bootloader transient page-table frames are reclaimed through
    // `BootInfo.reclaim_ranges` (core/kernel/docs/initialization.md § Phase 3
    // and § Phase 7). `BOOT_TABLE_POOL` (the BSS seed of the Phase 3 tables) is
    // part of the kernel image and cannot be freed to buddy; its unused portion
    // is accepted waste.

    // SAFETY: boot_info_phys was validated in Phase 0 and the direct map covers
    // it and the memory map since Phase 3.
    let memory_map = unsafe { mm::init::memory_map(boot_info_phys) };

    // Seed the leaf-table reserve the kernel-stack guard pages split the
    // direct map from (`mm::stack_guard`), one frame per 2 MiB chunk of RAM,
    // before the idle stacks below hole their guards and while the buddy is
    // pristine.
    #[cfg(not(test))]
    // SAFETY: the single boot thread, once, after Phase 3 and before any hole.
    unsafe {
        mm::stack_guard::seed(mm::stack_guard::reserve_frames(memory_map), allocator);
    }

    // Decide whether the kernel runs on shadow stacks (x86-64: when the BSP
    // reports CET shadow stacks and the Phase-1 transient-execution selection
    // rewrites no return; riscv64: when every hart advertises Zicfiss and the
    // firmware lets the boot hart turn its shadow stacks on), before the per-CPU storage
    // below keeps each CPU's shadow-stack pages and before any Thread slot is
    // sized (core/kernel/docs/return-address-integrity.md).
    #[cfg(not(test))]
    {
        // SAFETY: the single boot thread, once, before any shadow-stack page
        // is laid out.
        unsafe { arch::current::shadow_stack::decide() };
        sched::thread_slot::set_shadow_stack_pages(u64::from(
            arch::current::shadow_stack::enabled(),
        ));
    }

    // Allocate the per-CPU storage slabs (`sched::init_storage`: scheduler,
    // idle TCB and idle-stack slabs, idle stacks, watchdog ticks, PerCpuData and
    // APIC IDs, and the x86-64 AP GDT/TSS/IST tables and NMI-backtrace storage)
    // sized to boot_cpu_count. Must precede Phase 5: timer::init arms the BSP
    // timer, and timer_tick reads the scheduler slab via CPU_COUNT +
    // SCHEDULERS_PTR.
    // SAFETY: the single boot thread, once, after Phase 3 (the slabs come from
    // the live buddy and are reached through the direct map) and before any
    // reader of the slabs runs (Phase 5 on).
    unsafe { sched::init_storage(boot_cpu_count, allocator) };

    // Allocate entropy subsystem storage (per-CPU CSPRNGs, jitter accumulators,
    // self-test samples, and the central pool) from the buddy allocator,
    // alongside the scheduler slabs and for the same reason: before the Phase-7
    // user-cap drain, while the buddy still holds large contiguous blocks.
    #[cfg(not(test))]
    entropy::init_storage(boot_cpu_count, allocator);

    // Allocate the per-CPU syscall scratch buffers, for the same reason, and
    // before any syscall.
    #[cfg(not(test))]
    syscall::scratch::init_storage(boot_cpu_count, allocator);

    // Allocate the core-key and sibling-ring slabs (core/kernel/docs/scheduler.md
    // § SMT Awareness), for the same reason.
    #[cfg(not(test))]
    topology::init_storage(boot_cpu_count, allocator);

    // Check, copy and publish the NUMA topology (core/kernel/docs/initialization.md
    // § Phase 4), before the Phase-7 drain cuts RAM at its range boundaries.
    #[cfg(not(test))]
    {
        // SAFETY: Phase 3 has completed; the BootInfo page is unscrubbed until
        // Phase 9.
        let numa_info = unsafe { boot_numa(boot_info_phys) };
        let (_, ram_top) = mm::init::dram_bounds();
        // SAFETY: the direct map covers RAM up to `ram_top`; the NUMA pages
        // are a reclaim range, unscrubbed until Phase 9, which nothing writes;
        // the single boot thread, once, before the APs start.
        unsafe { numa::init(&numa_info, boot_cpu_count, ram_top, allocator) };
    }

    // Allocate the frame map table (per-frame user-mapping counts,
    // core/kernel/docs/memory-internals.md § Frame Map Table) before the
    // Phase-7 drain, while the buddy still holds 1 MiB blocks, and before
    // Phase 9 installs the first user mapping.
    let (_, dram_top) = mm::init::dram_bounds();
    // SAFETY: the single boot thread, once, after Phase 3 and before any user
    // mapping or the Phase-7 drain.
    unsafe { mm::frame_map::init(allocator, memory_map, dram_top) };

    // Carve the CSpace registry arena (one id per DRAM page,
    // core/kernel/docs/capability-internals.md § CSpace Registry) for the same
    // reason: before the Phase-7 drain, while the buddy still holds 1 MiB
    // blocks, and before Phase 7 registers the root CSpace.
    // SAFETY: the single boot thread, once, after Phase 3 and before the
    // Phase-7 drain and any CSpace id allocation.
    unsafe { cap::init_cspace_registry(allocator) };

    // Initialize the CPU-to-hardware-id mapping (wakeup and shootdown IPI
    // targets, and the riscv64 hart an APLIC route targets). Before Phase 5:
    // riscv64 `interrupts::init_bsp_local` checks the BSP's hart id against the
    // IMSIC layout.
    #[cfg(not(test))]
    {
        // SAFETY: Phase 3 has completed; the ids are read through the direct
        // map from the CPU-id pages the validated BootInfo names, unscrubbed
        // until Phase 9, and nothing writes them.
        let cpu_ids = unsafe { boot_cpu_ids(boot_info_phys, boot_cpu_count) };
        // SAFETY: single-threaded boot; init_storage allocated the id slab;
        // init_apic_ids writes it once before SMP is active.
        unsafe { percpu::init_apic_ids(cpu_ids) };
    }

    // ── Phase 5: architecture hardware initialization ─────────────────────────
    // SAFETY: single-threaded boot phase; direct map and per-CPU storage
    // active; called once during initialization; dependencies (Phases 2-4)
    // completed.
    unsafe {
        arch::current::interrupts::init(allocator);
    }
    // Size the IRQ routing table from the interrupt controllers the init above
    // discovered (x86-64: the I/O APICs' GSIs; riscv64: the ids the admitted
    // APLIC domains implement), and allocate one delivery gate per boot CPU,
    // before any line is routed or message target minted (Phase 9 on).
    #[cfg(not(test))]
    irq::init_table(arch::current::interrupts::irq_line_count(), allocator);
    // Install per-CPU GS-base (x86-64) / tp (RISC-V) for the BSP.
    // Must be before timer::init() — the timer ISR calls current_cpu() which
    // reads GS-base. Without this, a timer interrupt before init_bsp reads
    // garbage from gs:[0].
    #[cfg(not(test))]
    // SAFETY: GDT/TSS loaded by interrupt init above; current_cpu() not yet
    // called; BSP per-CPU initialization happens once during boot.
    unsafe {
        percpu::init_bsp();
    }
    // The BSP runs on the handoff stack, through the direct map, until
    // `sched::enter`: its base is the floor of the riscv64 trap entry's
    // overflow check (`percpu::PerCpuData::kernel_stack_floor`).
    #[cfg(not(test))]
    {
        let entry_sp = stack_depth::boot_entry_sp();
        if entry_sp != 0
        {
            let base = stack_depth::handoff_base(
                entry_sp,
                mm::PAGE_SIZE as u64,
                boot_protocol::layout::HANDOFF_STACK_BYTES as u64,
            );
            // SAFETY: init_bsp installed the BSP's per-CPU pointer above;
            // `base`'s direct-map address is the base of the stack the BSP
            // runs on.
            unsafe { percpu::set_kernel_stack_floor(mm::paging::phys_to_virt(base)) };
        }
    }
    // `current_cpu()` (and thus the panic-context dump) is safe from here.
    #[cfg(not(test))]
    PANIC_DUMP_READY.store(true, core::sync::atomic::Ordering::Release);
    // Report the boot CPU's extended-state save-area size, which sizes every
    // Thread slot (`sched::thread_slot`) and so the Phase 7 seed reserve:
    // x86-64 the XSAVE size of the components `interrupts::init` enabled,
    // riscv64 the boot hart's vlenb. After `percpu::init_bsp`, because a
    // riscv64 hart without V takes a fatal trap at that read, and the trap
    // handler reads `current_cpu()`.
    #[cfg(not(test))]
    // SAFETY: BSP, single-threaded boot; the trap vector (and riscv64
    // sscratch) is installed by `interrupts::init` and the per-CPU pointer
    // by `percpu::init_bsp`, above; called once, before any Thread exists.
    unsafe {
        arch::current::fpu::report_save_area();
    }
    // Disable, for user mode, the state the kernel does not switch (riscv64:
    // `sstateen0` and `senvcfg`, whose accesses halt the boot by name on a
    // hart without Ssstateen or whose firmware keeps either CSR from S-mode;
    // x86-64: no-op). After `percpu::init_bsp` for the same reason as the read
    // above: the trap a missing extension or grant raises reads
    // `current_cpu()`.
    #[cfg(not(test))]
    // SAFETY: BSP in ring 0 / S-mode; `interrupts::init` installed the trap
    // vector (and riscv64 sscratch) and `percpu::init_bsp` the per-CPU
    // pointer, above.
    unsafe {
        arch::current::cpu::disable_unswitched_user_state();
    }
    // Describe the BSP's performance counters, leave its user counters
    // stopped, and log the description (`perfmon`). After
    // `percpu::init_bsp`, whose entry holds the state, and after
    // `cpu::enable_smep_smap` (x86-64) and `interrupts::init` (riscv64) wrote
    // the grant this starts from.
    #[cfg(not(test))]
    // SAFETY: BSP in ring 0 / S-mode with interrupts disabled, once, its
    // per-CPU pointer installed, before any thread enters user mode.
    unsafe {
        perfmon::init_this_cpu(true);
    }
    // Initialise the BSP's own interrupt-controller state that needs its
    // per-CPU pointer (riscv64: its IMSIC file, whose first AIA CSR access
    // halts the boot by name when the firmware keeps the CSRs from S-mode;
    // x86-64: no-op). After `percpu::init_bsp` for the same reason as above.
    #[cfg(not(test))]
    // SAFETY: BSP in ring 0 / S-mode with interrupts disabled, once;
    // `interrupts::init` and `percpu::init_bsp` ran above, and Phase 4
    // allocated the per-CPU storage.
    unsafe {
        arch::current::interrupts::init_bsp_local();
    }
    // Assert the boot-gated paging extensions (riscv64: Svpbmt / Svinval /
    // Svnapot from the bootloader-confirmed hart caps; x86-64: no-op). The
    // paging code uses them unconditionally from here on.
    #[cfg(not(test))]
    // SAFETY: BSP, single-threaded boot; capture_kernel_mmio ran in Phase 2.
    unsafe {
        arch::current::paging::verify_paging_extensions();
    }
    // Choose the idle loop's wait (x86-64 MWAIT, riscv64 Zawrs WRS.NTO, where
    // every CPU has it) before any AP starts and any idle thread runs.
    #[cfg(not(test))]
    {
        let wait = arch::current::cpu::init_idle_wait();
        kprintln!("idle: wait {wait}");
    }
    // Enable hardware address-space tags (x86-64 PCID / RISC-V ASID) where
    // available, seeding the tag pool sized to boot_cpu_count. Where the feature
    // is absent this is a no-op and the kernel keeps the full-flush
    // context-switch path. Must precede any tagged activate (Phase 9 / scheduler).
    #[cfg(not(test))]
    {
        // SAFETY: BSP, ring 0 / S-mode; kernel root active; called once before
        // any tagged activate.
        let hw_tags = unsafe { arch::current::paging::enable_tagged_tlb() };
        // SAFETY: BSP, single-threaded boot; `allocator` is the live frame
        // allocator; called once before any tagged activate.
        unsafe { mm::tag_allocator::enable(hw_tags, boot_cpu_count as usize, allocator) };
    }
    // Turn shadow stacks on for the BSP, decided in Phase 4, before the timer
    // enables interrupts: from here every return on this CPU is checked.
    // `enable` returns without a `ret`, and this function never returns, so
    // no frame live before it returns after it.
    #[cfg(not(test))]
    if arch::current::shadow_stack::enabled()
    {
        // SAFETY: CPU 0 is the BSP, below CPU_COUNT; Phase 4 has run.
        let cpu_pages = unsafe { sched::cpu_shadow_pages(0) };
        // SAFETY: Phase 5 on the BSP alone, interrupts disabled, shadow
        // stacks decided on; Phase 4 laid out and converted the BSP's pages.
        let top = unsafe { arch::current::shadow_stack::prepare_boot_cpu(allocator, cpu_pages) };
        // SAFETY: after `prepare_boot_cpu`, which returned `top`, interrupts
        // disabled, from this function, which never returns.
        unsafe { arch::current::shadow_stack::enable(top) };
        kprintln!("shadow stacks: on");
    }
    // SAFETY: IDT installed and interrupts initialized above; syscall entry
    // point registered during arch init; single-threaded boot phase.
    unsafe {
        arch::current::syscall::init();
    }
    // Enable preemption timer at 1 ms period (both architectures).
    // The slice lengths it times are in core/kernel/docs/scheduler.md
    // § Time Slice Policy.
    // The period is a tuning value; it bounds no capacity.
    // timer::init() enables interrupts as its final step.
    // SAFETY: IDT/GDT/interrupts initialized above; percpu initialized;
    // called once during boot with all prerequisites met.
    unsafe {
        arch::current::timer::init(1_000);
    }
    // Arm the BSP's hardlockup detector now that its timer runs: the x86-64
    // overflow period is set at the TSC rate `timer::init` took.
    #[cfg(not(test))]
    // SAFETY: BSP in ring 0 / S-mode, once, after `perfmon::init_this_cpu`,
    // Phase 4 and `timer::init` above, before any thread enters user mode.
    unsafe {
        perfmon::arm_this_cpu(true);
    }

    // Seed the entropy pool from the firmware boot seed (where the bootloader
    // supplied one), hardware RNG (where present, health-gated), and boot-time
    // jitter, then open the kernel draw API. After timer::init so the cycle
    // counter is live for jitter samples.
    #[cfg(not(test))]
    {
        // The seed and its length are read through the direct map rather
        // than copied out in `kernel_entry`, so the BootInfo page holds the
        // only copy and one scrub covers it. The length is clamped because
        // the Phase-0 validator does not check it.
        let bi = mm::paging::phys_to_virt(boot_info_phys) as *mut BootInfo;
        {
            // SAFETY: the direct map covers all RAM since Phase 3 but the
            // kernel-stack guard pages (`mm::stack_guard`), and the `BootInfo`
            // page is none of them; boot_info_phys was validated in Phase 0.
            // Single-threaded boot, and no live BootInfo
            // reference aliases the page; the shared borrow taken here ends
            // before the scrub below writes through `bi`.
            let seed: &[u8; 32] = unsafe { &(*bi).boot_entropy_seed };
            // SAFETY: as for `seed`: a field of the validated BootInfo page,
            // which the direct map reaches and nothing writes during the read.
            let len = unsafe { (*bi).boot_entropy_len } as usize;
            entropy::init(seed.get(..len).unwrap_or(seed), vmgenid_paddr);
        }

        // Scrub the boot seed, its length, and the two KASLR bases once consumed:
        // the BootInfo page is a Phase-7 reclaim range donated to userspace
        // (core/kernel/docs/cross-boundary-disclosure.md § Kernel state in donated
        // memory). All Phase-3 consumers of the two bases have run; later phases
        // read only layout-free BootInfo fields. Phase 9's reclaim scrub zeroes
        // the whole page again before init runs; this earlier scrub keeps the
        // secrets from outliving their last consumer.
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every write is to a field of the BootInfo page, which the direct map reaches \
                      and which no reference aliases on the single boot thread"
        )]
        // SAFETY: as above; each seed byte's offset is below the seed array's
        // length. Volatile stores, one per primitive, so the scrub of this
        // donated page cannot be elided as a dead store.
        unsafe {
            let seed: *mut [u8] = core::ptr::addr_of_mut!((*bi).boot_entropy_seed);
            for i in 0..seed.len()
            {
                core::ptr::write_volatile(seed.cast::<u8>().add(i), 0u8);
            }
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*bi).boot_entropy_len), 0u32);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*bi).kernel_virtual_base), 0u64);
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*bi).direct_map_base), 0u64);
        }
    }

    // ── Phase 6: platform resource validation ─────────────────────────────────
    // Validate mmio_apertures from BootInfo before Phase 7 mints caps from
    // them. (kernel_mmio was cached in Phase 2 so Phase 5 arch init can
    // read it.)
    // SAFETY: single-threaded boot Phase 6; first and only call.
    let mmio_apertures = unsafe { platform::validate_mmio_apertures(boot_info_phys) };
    // SAFETY: single-threaded boot Phase 6, before any syscall; the one call.
    unsafe { platform::init_sleep(boot_info_phys, mmio_apertures) };

    // ── Phase 7: capability system ─────────────────────────────────────────────
    // Initialises the root CSpace and mints initial capabilities for all
    // boot-provided hardware resources. `cspace_layout` is held `mut` so
    // the late-reclaim pass at the end of Phase 8 can append the AP
    // trampoline cap to its descriptor table before Phase 9 consumes it.
    // The persistent-store region's header, before its capability exists.
    mm::pstore::init_header();
    let mut cspace_layout = cap::init_capability_system(mmio_apertures, boot_info_phys);
    kprintln!(
        "capability system initialised, {} slots populated",
        cspace_layout.total_populated
    );

    // ── Phase 8: scheduler ────────────────────────────────────────────────────
    // Initialise per-CPU scheduler state and create idle threads.
    // cpu_count from BootInfo (populated by bootloader from ACPI MADT / DTB).
    // APs are not yet started; sched::init initialises an idle TCB for every CPU
    // in the per-CPU storage allocated in Phase 4, so AP startup can call
    // sched::ap_enter without allocating.
    // SAFETY: the single boot thread, once, after Phases 3 and 4;
    // boot_cpu_count is the count init_storage sized the slabs for.
    let cpu_count = unsafe { sched::init(boot_cpu_count) };
    kprintln!(
        "scheduler initialised, {} CPU{}",
        cpu_count,
        if cpu_count == 1 { "" } else { "s" }
    );

    // Record the boot CPU's core key before any AP records its own; the boot
    // CPU links the rings from them once every AP is online (below).
    // SAFETY: on CPU 0, below CPU_COUNT, once, after Phase 4's
    // topology::init_storage and before build_sibling_rings.
    #[cfg(not(test))]
    unsafe {
        topology::record_this_cpu(0);
    }

    // SMP startup brings every AP online on the idle threads `sched::init` just
    // initialised, through `ap_trampoline::setup_trampoline` / `start_ap` behind
    // the `arch::current` facade; the APS_READY dependency and barrier rules are
    // in core/kernel/docs/initialization.md § Phase 8.
    #[cfg(not(test))]
    {
        // `kernel_entry` raised a zero count to one.
        let ap_count = boot_cpu_count.saturating_sub(1) as usize;
        if ap_count > 0
        {
            if trampoline_pa == 0
            {
                // A listed CPU that cannot be started is fatal
                // (core/kernel/docs/initialization.md § Phase 8).
                fatal("smp: no AP trampoline page; listed CPUs cannot be brought online");
            }
            // The hardware ids of this and each AP's `online` line map the
            // logical CPU indices the watchdog names to the platform's CPUs
            // (`cargo xtask test wedge` selects a CPU by it).
            // SAFETY: CPU 0 is below CPU_COUNT, and the APIC id slab was
            // filled in Phase 4.
            let bsp_hw_id = unsafe { percpu::apic_id_for(0) };
            kprintln!(
                "smp: starting {} AP(s); BSP is CPU 0 (hardware id {:#x})",
                ap_count,
                bsp_hw_id
            );

            // Copy/patch the trampoline code into the physical page.
            // SAFETY: direct physical map active (Phase 3); trampoline_pa
            // from BootInfo points to the bootloader-allocated trampoline page
            // (below 1 MiB on x86-64; any 4 KiB frame on RISC-V).
            unsafe {
                arch::current::ap_trampoline::setup_trampoline(trampoline_pa);
            }

            let entry_fn = kernel_entry_ap as *const () as u64;
            // SAFETY: the BootInfo page and the CPU-id pages are intact
            // until Phase 9's reclaim scrub, and nothing writes the ids.
            let hw_ids = unsafe { boot_cpu_ids(boot_info_phys, boot_cpu_count) };

            for cpu_idx in 1..=ap_count
            {
                // `boot_cpu_ids` clamps the ids to `MAX_CPUS`; a count past
                // it lists a CPU with no id, which cannot be started.
                let Some(&hw_id) = hw_ids.get(cpu_idx)
                else
                {
                    fatal("smp: a listed CPU has no hardware id; it cannot be brought online");
                };
                // SAFETY: the idle stacks and their tops slab come from
                // Phase 4 storage (sched::init_storage), and the idle TCBs
                // were initialised in Phase 8 (sched::init);
                // cpu_idx < boot_cpu_count by the loop bound.
                let stack_top = unsafe { sched::idle_stack_top_for(cpu_idx) };

                // The previous AP's records precede its APS_READY increment,
                // which the wait below observed (ap_step module doc).
                ap_step::clear();

                // Arch-specific: write params + send SIPI / SBI hart_start.
                // SAFETY: trampoline setup complete above; all boot phases
                // (2-8) initialized; AP will use shared kernel state.
                let ok = unsafe {
                    arch::current::ap_trampoline::start_ap(
                        trampoline_pa,
                        cpu_idx as u32,
                        hw_id,
                        entry_fn,
                        stack_top,
                    )
                };
                // A listed CPU that cannot be started is fatal
                // (core/kernel/docs/initialization.md § Phase 8); on x86-64
                // SIPI delivery is unacknowledged, so `start_ap` cannot
                // report one, and a CPU that never answers is caught by the
                // bounded wait below.
                if !ok
                {
                    fatal("smp: start_ap failed; a listed CPU cannot be brought online");
                }

                // Bounded in time, not spins: an AP that never answers
                // (an unacknowledged SIPI, a hart the SBI started into a
                // fault) halts the boot naming it instead of hanging it.
                let online = bounded_wait::spin_until(
                    || APS_READY.load(Ordering::Acquire) >= cpu_idx as u32,
                    arch::current::timer::elapsed_us,
                    AP_ONLINE_BUDGET_US,
                );
                if !online
                {
                    report_ap_not_online(cpu_idx, hw_id);
                    fatal("smp: a listed CPU did not come online");
                }
            }

            kprintln!("smp: {} APs online", ap_count);
        }

        // Every CPU has recorded its core key: each AP before the APS_READY
        // increment the wait above observed with Acquire. Link and publish
        // the sibling rings the scheduler's placement reads.
        // SAFETY: the boot CPU, once, with the count init_storage sized the
        // slabs for; every AP's record is ordered before this by the wait.
        let rings = unsafe { topology::build_sibling_rings(boot_cpu_count as usize) };
        kprintln!(
            "topology: {} core(s), at most {} thread(s) per core",
            rings.cores,
            rings.max_threads
        );
    }

    // Validate the entropy subsystem now that every CPU's generator is live:
    // per-CPU independence + sanity (a power-on self-test). The PASS/FAIL marker
    // is scraped by the `run --runs` fail-regex.
    #[cfg(not(test))]
    entropy::selftest::run(cpu_count as usize);

    // With every AP executing at kernel virtual addresses, retire the low-VA
    // identity mapping at `trampoline_pa` (TLB shootdown) and mint its
    // late-reclaim Memory cap (core/kernel/docs/initialization.md § Phase 8). Its
    // parameter block, which carried kernel VAs, is zeroed with every other
    // reclaim range by `cap::scrub_reclaim_ranges` in Phase 9.
    #[cfg(not(test))]
    if trampoline_pa != 0
    {
        // SAFETY: the Acquire wait above observed `APS_READY` reach the AP
        // count, so no AP is still inside the trampoline page; this boot
        // path runs on the BSP before `sched::enter`, so it cannot migrate between
        // harts during the call (the riscv64 implementation's precondition).
        unsafe {
            mm::paging::unmap_identity_page(trampoline_pa);
        }
        // Re-resolve `BootInfo` through the direct physical map; Phase 3 left
        // no identity mapping of it. (Phase 7's `cap::init_capability_system`
        // does the same translation from `boot_info_phys`.)
        // SAFETY: direct map covers all RAM since Phase 3 but the kernel-stack
        // guard pages, and the `BootInfo` page is none of them; boot_info
        // physical address validated in Phase 0.
        let info_dm = unsafe { &*(mm::paging::phys_to_virt(boot_info_phys) as *const BootInfo) };
        // SAFETY: ROOT_CSPACE installed in Phase 7; trampoline page no
        // longer mapped at its PA; single-threaded boot.
        unsafe {
            let cs = cap::root_cspace_mut()
                .unwrap_or_else(|| fatal("late reclaim: ROOT_CSPACE missing"));
            cap::mint_late_reclaim_memory_caps(cs, info_dm, &mut cspace_layout);
        }
    }

    // Every kernel stack running so far has its guard page out of the direct
    // map (`mm::stack_guard`); halt if one is mapped, which would let an
    // overflow of its stack write the page beneath without a fault.
    #[cfg(not(test))]
    check_stack_guards(cpu_count as usize);

    // ── Phase 9: create and launch init ───────────────────────────────────────
    // Gated #[cfg(not(test))]: Phase 9 uses the typed-memory retype paths
    // and arch-specific functions unavailable in the host test environment.
    // Tests exercise Phases 0-8 via their individual stub functions;
    // kernel_entry is never invoked.
    #[cfg(not(test))]
    {
        if init_image.segment_count == 0 || init_image.entry_point == 0
        {
            fatal("init image missing or has no entry point");
        }

        // PIE init (#39): draw the load bias, relocate the image in place
        // through the direct map, and bias the segment VAs and entry point.
        // ET_EXEC images pass through untouched.
        let init_image = pie_rebase_init_image(init_image);

        kprintln!(
            "init: {} segments entry={:#x}",
            init_image.segment_count,
            init_image.entry_point
        );

        // Choose init's bootstrap VA layout once; threaded through the InitInfo
        // mapping, the stack mapping, and the entry-register arg below so all
        // three agree even when ASLR (#39) makes the choice per-boot random.
        let init_layout = mm::address_space::choose_init_layout();

        // Create init's user address space via the typed-memory boot path:
        // a slab of `cap::INIT_ASPACE_PAGES` is retyped from `SEED_MEMORY`
        // (page 0 = wrapper page holding `AddressSpaceObject` + inlined
        // `AddressSpace`; page 1 = root PT; the rest = PT growth pool). The
        // wrapper header is the cap object inserted into init's CSpace below.
        // SAFETY: SEED installed in Phase 7; single-threaded Phase 9.
        let (init_as_obj_nn, init_as_ptr) =
            unsafe { cap::boot_retype_aspace(cap::seed_memory_ref(), cap::INIT_ASPACE_PAGES) };
        // init's AS is built from typed memory (boot_retype_aspace), so the
        // buddy allocator is unused here.
        let _ = allocator;

        // Map each ELF LOAD segment into the init address space via
        // `map_page`, whose intermediate PT pages come from `kernel_pt_pool`
        // (the kernel-direct path). The wrapper's growth pool is
        // reserved for init's later userspace pooled maps.
        for seg in init_segments(&init_image)
        {
            // SAFETY: init_as_ptr is the AddressSpace freshly retyped above,
            // which nothing frees or reaches mutably during Phase 9.
            let init_as = unsafe { &*init_as_ptr };
            // SAFETY: `seg` is a bootloader-provided segment of the init
            // image; its data lives in bootloader-loaded memory accessible via
            // the direct physical map (Phase 3).
            unsafe { init_as.map_segment(seg) }
                .unwrap_or_else(|()| fatal("failed to map init segment"));
        }
        // The bootloader loaded init's segments, and the PIE rebase above
        // relocated them, through data stores; instruction fetch on every hart
        // must see them before init runs (mm::icache).
        mm::icache::sync_user_code();

        // Insert an AddressSpace cap for init's own address space into the root
        // CSpace (so init can create threads bound to it), followed by a reclaimable
        // Memory cap per init segment, which init donates to memmgr's pool at reap
        // (docs/process-lifecycle.md § Init reap).
        let (init_aspace_cap_slot, segment_memory_base, segment_memory_count) = {
            use cap::object::{KernelObjectHeader, MemoryObject, ObjectType};
            use cap::slot::{AsRights, MemRights};

            // SAFETY: ROOT_CSPACE initialized in Phase 7, still owned by kernel
            // (not yet transferred to init); single-threaded boot phase.
            let cs =
                unsafe { cap::root_cspace_mut() }.unwrap_or_else(|| fatal("ROOT_CSPACE missing"));

            let aspace_slot = cs
                .insert_cap_typed(AsRights::MAP, init_as_obj_nn)
                .unwrap_or_else(|_| fatal("cannot insert init AddressSpace cap"));

            // Memory caps for each init segment (phys base + size + permissions).
            // Minted reclaimable: full byte ledger + `owns_memory = true` +
            // `register_owned_range` so init's reap-handoff donation
            // (`procmgr.REGISTER_INIT_TEARDOWN` → `memmgr.DONATE_MEMORY_CAPS`)
            // routes these pages into memmgr's pool. The segments live in EFI
            // LoaderData (not in the buddy free list at boot — see
            // `core/kernel/src/mm/init.rs` `collect_exclusions`), so
            // `register_owned_range` accounts for them in the buddy's
            // `total_pages` ledger. memmgr holds the cap from then
            // on; the post-handoff buddy is sealed, so the `dealloc_object` →
            // `free_range` path is a tripwire, not an expected reclaim.
            let segments = init_segments(&init_image);
            let seg_count = segments.len();
            let mut seg_base: u32 = 0;
            for (i, seg) in segments.iter().enumerate()
            {
                // Full rights regardless of the segment's protection. This cap
                // is held only to donate the frame into memmgr's pool at init's
                // reap, where it becomes general anonymous RAM any consumer may
                // map writable (demand paging, REQUEST_MEMORY_CAPS). Cap rights
                // gate derivation, not the live mapping: init's segments are
                // already mapped at their true protection (R/RW/RX) by
                // `map_segment` above, so a writable cap cannot widen a running
                // segment. A narrower cap donates a non-writable frame that
                // fails downstream writable maps. Mirrors the boot-module and
                // reclaim-scratch mints (`core/kernel/src/cap/mod.rs`).
                let rights = MemRights::BOOT_RAM;
                // The bootloader encodes the ELF in-page offset into
                // `phys_addr` so `map_segment` can preserve
                // `phys & 0xFFF == virt & 0xFFF`. The Memory cap exposed
                // to userspace describes whole pages, so mask the base
                // down and ceil-round the size to PAGE_SIZE — upholds
                // MemoryObject's alignment invariant for downstream
                // sys_mem_map / sys_memory_split. A segment whose rounded
                // size wraps describes no RAM.
                let phys_aligned = seg.phys_addr & !PAGE_MASK;
                let in_page_off = seg.phys_addr & PAGE_MASK;
                let size_aligned = in_page_off
                    .checked_add(seg.size)
                    .and_then(|bytes| bytes.checked_next_multiple_of(PAGE_BYTES))
                    .unwrap_or_else(|| fatal("an init segment's size wraps"));
                // SAFETY: segment phys range is disjoint from buddy
                // free list (excluded in `core/kernel/src/mm/init.rs` `collect_exclusions`)
                // and from boot module ranges; single-threaded boot.
                unsafe {
                    crate::mm::with_frame_allocator(|alloc| {
                        alloc.register_owned_range(phys_aligned, size_aligned);
                    });
                }
                let fo_nn = cap::mint_phase7_body(MemoryObject {
                    header: KernelObjectHeader::with_ancestor(
                        ObjectType::Memory,
                        cap::seed_header_nn(),
                    ),
                    base: phys_aligned,
                    size: size_aligned,
                    available_bytes: core::sync::atomic::AtomicU64::new(size_aligned),
                    owns_memory: core::sync::atomic::AtomicBool::new(true),
                    allocator: crate::cap::retype::RetypeAllocator::new_inline(),
                    lock: core::sync::atomic::AtomicU32::new(0),
                    slot_count: core::sync::atomic::AtomicU32::new(0),
                });
                let slot = cs
                    .insert_cap_typed(rights, fo_nn)
                    .unwrap_or_else(|_| fatal("cannot insert init segment Memory cap"));
                cap::note_owns_memory_minted(size_aligned);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "seg_count is segment_count (a u32) widened, so i fits"
                )]
                cap::extend_slot_run_or_fatal(
                    &mut seg_base,
                    i as u32,
                    slot.get(),
                    "init segment Memory caps are not in consecutive slots",
                );
            }
            kprintln!(
                "init: address space ready, aspace_cap={} memory_caps={}",
                aspace_slot.get(),
                seg_count,
            );
            (aspace_slot.get(), seg_base, seg_count as u32)
        };

        // ── Populate InitInfo region ─────────────────────────────────────────
        // Allocate enough physical pages for InitInfo + CapDescriptor array +
        // command line, fill them via the direct map, then map read-only into
        // init's address space starting at the chosen InitInfo VA. Each backing page
        // also gets a reclaimable Memory cap minted into init's CSpace so the
        // pages flow into memmgr's pool through init's reap-handoff donate
        // path (`register_init_reap_objects` in `services/init/src/service.rs`,
        // init's Handover stage per services/init/docs/bootstrap.md).
        let info_page_virt = {
            use cap::object::{KernelObjectHeader, MemoryObject, ObjectType};
            use cap::slot::MemRights;
            use init_protocol::{
                INIT_PROTOCOL_VERSION, InitFramebufferInfo, InitInfo, InitPixelFormat,
            };

            // Re-read `BootInfo.framebuffer` via the direct physical map so
            // init can forward the geometry to devmgr. The bootloader's
            // captured GOP framebuffer identity dies at `ExitBootServices`;
            // this is the only path from there to userspace.
            // SAFETY: direct map covers all RAM since Phase 3 but the
            // kernel-stack guard pages, and the `BootInfo` page is none of
            // them; boot_info_phys validated in Phase 0; same pattern as
            // `info_dm` above.
            let boot_info_for_fb =
                unsafe { &*(mm::paging::phys_to_virt(boot_info_phys) as *const BootInfo) };
            let fb_in = boot_info_for_fb.framebuffer;
            let init_framebuffer = InitFramebufferInfo {
                physical_base: fb_in.physical_base,
                width: fb_in.width,
                height: fb_in.height,
                stride: fb_in.stride,
                pixel_format: match fb_in.pixel_format
                {
                    boot_protocol::PixelFormat::Rgbx8 => InitPixelFormat::Rgbx8,
                    boot_protocol::PixelFormat::Bgrx8 => InitPixelFormat::Bgrx8,
                },
            };

            // Check the bootloader's boot-device record and copy it for
            // init, which hands it to vfsd. A record no compliant bootloader
            // writes halts the boot: the kernel refuses a non-compliant
            // BootInfo everywhere else, and here, unlike at Phase 0, the
            // console can name the defect.
            let boot_device_in = boot_info_for_fb.boot_device;
            if let Err(defect) = boot_device_in.check()
            {
                kprintln!(emergency: "bootinfo: boot_device malformed, {}", defect.as_str());
                fatal("malformed BootInfo.boot_device");
            }
            let init_boot_device = init_protocol::InitBootDevice {
                flags: boot_device_in.flags,
                esp_partition_number: boot_device_in.esp_partition_number,
                esp_start_lba: boot_device_in.esp_start_lba,
                esp_size_lba: boot_device_in.esp_size_lba,
                esp_partition_guid: boot_device_in.esp_partition_guid,
                pci_segment: boot_device_in.pci_segment,
                pci_bus: boot_device_in.pci_bus,
                pci_device: boot_device_in.pci_device,
                pci_function: boot_device_in.pci_function,
                reserved: boot_device_in.reserved,
            };

            // The descriptors are already in the InitInfo region, written
            // there in Phases 7 and 8 right after the header and the
            // boot-module name table, within the capacity Phase 7 sized the
            // region for.
            // SAFETY: single-threaded boot; cspace_layout produced by Phases 7
            // and 8.
            let desc_slice = unsafe { cap::descriptors(&cspace_layout) };
            let desc_count = desc_slice.len();

            // Map each page read-only.
            let flags = mm::paging::PageFlags {
                readable: true,
                writable: false,
                executable: false,
                cache: crate::mm::paging::CacheMode::WriteBack,
            };

            // The InitInfo region is one physically contiguous extent, reserved
            // at Phase 7, so the descriptor array (which spans pages) lives in a
            // single backing allocation. init reads the descriptor slice as one
            // cross-page Rust slice; on release builds LLVM exploits provenance
            // assumptions about single-allocation slices to mis-load fields of
            // descriptors that straddle page boundaries, and a contiguous
            // physical extent removes the discrepancy between virtual and
            // physical contiguity. Every page of the region is mapped and
            // minted below; Phase 7 sized it for this boot's descriptors, and
            // the region was zeroed then, before they were written into it.
            let (block_phys, info_pages, descriptors_offset) = cap::take_init_info_block();
            debug_assert!(
                descriptors_offset.saturating_add(core::mem::size_of_val(desc_slice))
                    <= info_pages.saturating_mul(mm::PAGE_SIZE),
                "Phase 9: {desc_count} descriptors overrun the {info_pages}-page InitInfo region"
            );
            // Below the region's 64-page ceiling (the debug_assert above
            // states it; Phase 7 sized the region), so it fits a u32.
            let descriptors_offset = descriptors_offset as u32;
            for pg in 0..info_pages
            {
                let phys = pages_above(block_phys, pg, "InitInfo extent wraps");
                let map_va = pages_above(init_layout.init_info_va, pg, "InitInfo window wraps");
                // SAFETY: init_as_ptr is the AddressSpace retyped above, which
                // nothing frees or reaches mutably during Phase 9.
                let init_as = unsafe { &*init_as_ptr };
                // SAFETY: map_va lies in init's InitInfo window, in the user
                // half; phys is a page of the contiguous extent.
                unsafe { init_as.map_page(map_va, phys, flags) }
                    .unwrap_or_else(|()| fatal("failed to map InitInfo page"));
            }
            let info_base = mm::paging::phys_to_virt(block_phys) as *mut u8;

            // Write the InitInfo header's fields in place (it always fits in
            // the first page). Phase 7 zeroed the region and wrote the
            // boot-module name table after the header and its count into it
            // (`cap::mint_module_memory_caps`); those stay as written, and
            // the fields patched below stay zero until then. No copy of the
            // header is built on this stack.
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "page alignment (4096) exceeds InitInfo alignment (8)"
            )]
            let info_ptr = info_base.cast::<InitInfo>();
            // SAFETY: info_base is the region's page-aligned start, mapped
            // writable through the direct map, and the zeroed header is a
            // valid InitInfo (every field an integer, an array of them or the
            // pixel format, whose discriminant 0 is Rgbx8); single-threaded
            // boot, and no other reference to the header is live while this
            // one is.
            let info = unsafe { &mut *info_ptr };
            info.version = INIT_PROTOCOL_VERSION;
            info.cap_descriptor_count = desc_count as u32;
            info.cap_descriptors_offset = descriptors_offset;
            info.aspace_cap = u64::from(init_aspace_cap_slot);
            info.sched_control_cap = u64::from(cspace_layout.sched_control_slot);
            info.memory_base = u64::from(cspace_layout.memory_base);
            info.memory_count = u64::from(cspace_layout.memory_count);
            info.segment_memory_base = u64::from(segment_memory_base);
            info.segment_memory_count = u64::from(segment_memory_count);
            info.hw_cap_base = u64::from(cspace_layout.hw_cap_base);
            info.hw_cap_count = u64::from(cspace_layout.hw_cap_count);
            info.sbi_control_cap = u64::from(cspace_layout.sbi_control_slot);
            info.irq_range_cap = u64::from(cspace_layout.irq_range_slot);
            info.acpi_rsdp_memory_cap = u64::from(cspace_layout.acpi_rsdp_memory_slot);
            info.acpi_region_memory_base = u64::from(cspace_layout.acpi_region_memory_base);
            info.acpi_region_memory_count = u64::from(cspace_layout.acpi_region_memory_count);
            info.dtb_memory_cap = u64::from(cspace_layout.dtb_memory_slot);
            info.pstore_memory_cap = u64::from(cspace_layout.pstore_memory_slot);
            info.boot_device = init_boot_device;
            info.framebuffer = init_framebuffer;
            // Patched below: thread_cap and cspace_cap once those caps are
            // minted, init_stack_memory_* after the stack mint,
            // init_info_memory_* after the self-mint, and the memory
            // accounting after every owns_memory mint.

            // Mint a reclaimable Memory cap per InitInfo page so init's
            // reap-handoff donates the pages back to memmgr, which pools
            // them once unmapped. Caps carry full pool-frame rights (see the
            // per-mint comment below) and the standard reclaim flags
            // (RETYPE + owns_memory=true + full ledger).
            // SAFETY: ROOT_CSPACE initialised in Phase 7; single-threaded boot.
            let cs = unsafe { cap::root_cspace_mut() }
                .unwrap_or_else(|| fatal("ROOT_CSPACE missing for InitInfo mint"));
            let mut info_memory_base_slot: u32 = 0;
            for pg in 0..info_pages
            {
                let phys = pages_above(block_phys, pg, "InitInfo extent wraps");
                // No register_owned_range: these pages came from the buddy
                // (reserved at Phase 7), so they are already in `total_pages`.
                // `register_owned_range` would double-count.
                let fo_nn = cap::mint_phase7_body(MemoryObject {
                    header: KernelObjectHeader::with_ancestor(
                        ObjectType::Memory,
                        cap::seed_header_nn(),
                    ),
                    base: phys,
                    size: mm::PAGE_SIZE as u64,
                    available_bytes: core::sync::atomic::AtomicU64::new(mm::PAGE_SIZE as u64),
                    owns_memory: core::sync::atomic::AtomicBool::new(true),
                    allocator: crate::cap::retype::RetypeAllocator::new_inline(),
                    lock: core::sync::atomic::AtomicU32::new(0),
                    slot_count: core::sync::atomic::AtomicU32::new(0),
                });
                // Full rights, matching the segment caps above. This cap is
                // held only to donate the page into memmgr's pool at init's
                // reap, where it becomes general anonymous RAM any consumer may
                // map writable or executable (demand paging, REQUEST_MEMORY_CAPS).
                // Cap rights gate derivation, not the live mapping: the InitInfo
                // region is already mapped read-only into init by `map_page`
                // above, so a writable cap cannot widen it. A narrower cap
                // donates a frame that cannot satisfy a downstream RW/RX map and
                // fails the consumer's fault.
                let slot = cs
                    .insert_cap_typed(MemRights::BOOT_RAM, fo_nn)
                    .unwrap_or_else(|_| fatal("cannot insert InitInfo Memory cap"));
                cap::note_owns_memory_minted(mm::PAGE_SIZE as u64);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "pg < info_pages, at most INIT_INFO_MAX_PAGES (Phase 7)"
                )]
                cap::extend_slot_run_or_fatal(
                    &mut info_memory_base_slot,
                    pg as u32,
                    slot.get(),
                    "InitInfo Memory caps are not in consecutive slots",
                );
            }

            // Patch the just-written InitInfo header with the self-
            // referential cap slot range.
            #[expect(
                clippy::multiple_unsafe_ops_per_block,
                reason = "both writes are to fields of the InitInfo header at `info_base`, which \
                          the single boot thread owns"
            )]
            #[expect(
                clippy::cast_ptr_alignment,
                reason = "page alignment (4096) exceeds InitInfo alignment (8)"
            )]
            // SAFETY: info_base mapped writable through the direct map;
            // header lives at offset 0; single-threaded boot.
            unsafe {
                let info_ptr = info_base.cast::<InitInfo>();
                (*info_ptr).init_info_memory_base = u64::from(info_memory_base_slot);
                (*info_ptr).init_info_memory_count = info_pages as u64;
            }

            kprintln!(
                "init: InitInfo mapped, va={:#x} descriptors={} pages={}",
                init_layout.init_info_va,
                desc_count,
                info_pages,
            );

            info_base
        };

        // Map init's user stack (INIT_STACK_PAGES pages below the chosen stack
        // top) from the frames reserved at Phase 7, and mint a reclaimable Memory
        // cap for each backing page; the frames are already in the buddy's
        // `total_pages` ledger. The caps reach memmgr at init's reap
        // (docs/process-lifecycle.md § Init reap).
        let (init_stack_memory_base, init_stack_memory_count) = {
            use cap::object::{KernelObjectHeader, MemoryObject, ObjectType};
            use cap::slot::MemRights;

            const STACK_PAGES: usize = mm::address_space::INIT_STACK_PAGES;
            let stack_top = init_layout.init_stack_top;
            let rw_flags = mm::paging::PageFlags {
                readable: true,
                writable: true,
                executable: false,
                cache: crate::mm::paging::CacheMode::WriteBack,
            };

            // SAFETY: ROOT_CSPACE initialised in Phase 7; single-threaded boot.
            let cs = unsafe { cap::root_cspace_mut() }
                .unwrap_or_else(|| fatal("ROOT_CSPACE missing for stack mint"));

            let mut base_slot: u32 = 0;
            // Page `i` lies `i + 1` pages below the stack top.
            let mut virt = stack_top;
            for i in 0..STACK_PAGES
            {
                // Page reserved from the pristine buddy at Phase 7; the
                // post-drain buddy is empty.
                let phys = cap::init_stack_phys(i);

                // Zero the page through the kernel direct map.
                // SAFETY: phys_to_virt yields a valid kernel virtual address.
                unsafe {
                    let direct = mm::paging::phys_to_virt(phys);
                    core::ptr::write_bytes(direct as *mut u8, 0, mm::PAGE_SIZE);
                }

                virt = virt
                    .checked_sub(PAGE_BYTES)
                    .unwrap_or_else(|| fatal("init stack window wraps"));
                // SAFETY: init_as_ptr is the AddressSpace retyped above, which
                // nothing frees or reaches mutably during Phase 9.
                let init_as = unsafe { &*init_as_ptr };
                // SAFETY: virt in user range; phys freshly allocated.
                unsafe {
                    init_as
                        .map_page(virt, phys, rw_flags)
                        .unwrap_or_else(|()| fatal("failed to map init stack page"));
                }

                // Mint a reclaimable Memory cap covering this page.
                // No register_owned_range: the page came from the buddy
                // (reserved at Phase 7), so it is already in `total_pages`.
                // `register_owned_range` would double-count.
                let fo_nn = cap::mint_phase7_body(MemoryObject {
                    header: KernelObjectHeader::with_ancestor(
                        ObjectType::Memory,
                        cap::seed_header_nn(),
                    ),
                    base: phys,
                    size: mm::PAGE_SIZE as u64,
                    available_bytes: core::sync::atomic::AtomicU64::new(mm::PAGE_SIZE as u64),
                    owns_memory: core::sync::atomic::AtomicBool::new(true),
                    allocator: crate::cap::retype::RetypeAllocator::new_inline(),
                    lock: core::sync::atomic::AtomicU32::new(0),
                    slot_count: core::sync::atomic::AtomicU32::new(0),
                });
                // Full rights, matching the segment and InitInfo caps. This cap
                // is held only to donate the page into memmgr's pool at init's
                // reap, where it becomes general anonymous RAM any consumer may
                // map writable or executable. Cap rights gate derivation, not
                // the live mapping: init's stack is already mapped RW by
                // `map_page` above, so the EXECUTE right cannot make the running
                // stack executable. A narrower cap donates a frame that cannot
                // satisfy a downstream RX map and fails the consumer's fault.
                let slot = cs
                    .insert_cap_typed(MemRights::BOOT_RAM, fo_nn)
                    .unwrap_or_else(|_| fatal("cannot insert init stack Memory cap"));
                cap::note_owns_memory_minted(mm::PAGE_SIZE as u64);
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "i < STACK_PAGES, a small constant"
                )]
                cap::extend_slot_run_or_fatal(
                    &mut base_slot,
                    i as u32,
                    slot.get(),
                    "init stack Memory caps are not in consecutive slots",
                );
            }
            // The `STACK_GUARD_PAGES` guard pages below the stack are left
            // unmapped, so an overflow faults (mm::address_space's
            // `INIT_STACK_RESERVE`).
            (base_slot, STACK_PAGES as u32)
        };

        // Patch InitInfo with the just-minted stack cap slot range.
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "both writes are to fields of the InitInfo header at `info_page_virt`, which \
                      the single boot thread owns"
        )]
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "page alignment (4096) exceeds InitInfo alignment (8)"
        )]
        // SAFETY: info_page_virt mapped writable through the direct map;
        // header at offset 0; single-threaded boot.
        unsafe {
            let info_ptr = info_page_virt.cast::<init_protocol::InitInfo>();
            (*info_ptr).init_stack_memory_base = u64::from(init_stack_memory_base);
            (*info_ptr).init_stack_memory_count = u64::from(init_stack_memory_count);
        }

        // Patch the immutable memory-accounting facts. All `owns_memory` Memory
        // caps minted to init (Phase-7 drain/module/reclaim + the segment,
        // InitInfo, and stack caps above) are now in the ledger, so the
        // reserved total is the complement against installed RAM.
        let system_ram = mm::init::system_ram_bytes();
        let kernel_reserved = system_ram.saturating_sub(cap::owns_memory_minted_bytes());
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "both writes are to fields of the InitInfo header at `info_page_virt`, which \
                      the single boot thread owns"
        )]
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "page alignment (4096) exceeds InitInfo alignment (8)"
        )]
        // SAFETY: info_page_virt mapped writable through the direct map;
        // header at offset 0; single-threaded boot.
        unsafe {
            let info_ptr = info_page_virt.cast::<init_protocol::InitInfo>();
            (*info_ptr).system_ram_bytes = system_ram;
            (*info_ptr).kernel_reserved_bytes = kernel_reserved;
        }
        kprintln!(
            "init: memory accounted, system_ram={} kernel_reserved={} pool={}",
            klog::ByteSize(system_ram),
            klog::ByteSize(kernel_reserved),
            klog::ByteSize(cap::owns_memory_minted_bytes()),
        );

        // Every page Phase 8/9 consumes was reserved before the Phase-7 drain, so
        // the post-handoff buddy is empty (docs/userspace-memory-model.md § Ownership
        // Boundaries). The reap-time reverse path has not run yet, so any nonzero
        // free count here is a Phase-7 reservation or drain bug. debug_assert, not
        // assert: a stray free page wastes RAM but keeps kernel_reserved (its
        // complement) sound, so it must not brick a release boot; CI's debug
        // matrix enforces it.
        let buddy_free = crate::mm::with_frame_allocator(|alloc| alloc.free_page_count());
        kprintln!("init: post-handoff buddy free={buddy_free} pages");
        debug_assert!(
            buddy_free == 0,
            "post-handoff buddy is not empty — a Phase-7 reservation or drain leak",
        );

        // Retype a Thread slot (`sched::thread_slot::thread_slot_bytes`) from
        // SEED_MEMORY for init's Thread, in the layout `sys_cap_create_thread`
        // establishes: the guard page, the kernel stack, then the
        // `ThreadObject` followed by the TCB, then the per-thread FPU/SIMD/V
        // save area, then with shadow stacks on the shadow-stack page.
        let (init_thread_obj_nn, init_kstack_top, init_tcb) = {
            use cap::object::{KernelObjectHeader, ObjectType, ThreadObject};

            let bytes = sched::thread_slot::thread_slot_bytes();
            let seed = cap::seed_memory_ref();
            let offset = cap::retype::retype_allocate(seed, bytes)
                .unwrap_or_else(|_| fatal("SEED too small for init Thread slab"));
            // The slab's `bytes` lie inside SEED's range, so neither its base
            // nor any offset into it below wraps.
            let block_phys = seed.base.wrapping_add(offset);
            let block_virt = mm::paging::phys_to_virt(block_phys);
            // Init's shadow stack, as thread creation lays one out. Its first
            // run is `sched::enter`'s, not a switch-in, so the entry it holds
            // is never returned to.
            let init_shadow_phys = sched::thread_slot::shadow_page(block_phys);
            let init_shadow_stack = init_shadow_phys.map(|phys| {
                // SAFETY: the page is the fresh slab's last, owned here and
                // writable through the direct map until the hole below.
                unsafe {
                    arch::current::shadow_stack::init_stack(
                        mm::paging::phys_to_virt(phys),
                        init_image.entry_point,
                    )
                }
            });
            // Unmap the guard page below init's stack, and make the shadow
            // stack's page one, as thread creation does (`mm::stack_guard`).
            // SAFETY: after SMP bringup (Phase 8), with no lock held; the
            // guard is the fresh slab's first page, which nothing reaches
            // until the reclaim of init's Thread closes it, and the shadow
            // page its last, which nothing but init's shadow stack writes
            // until then; the returned epoch is stamped in init's TCB below,
            // before `sched::enter`.
            let Ok(init_guard_epoch) =
                (unsafe { mm::stack_guard::hole(block_phys, init_shadow_phys) })
            else
            {
                fatal("cannot unmap init's kernel stack guard page");
            };
            let kstack_top = block_virt.wrapping_add(sched::thread_slot::WRAPPER_OFFSET);
            let stack_floor = block_virt.wrapping_add(sched::thread_slot::STACK_OFFSET);
            // Paint init's kernel stack for the depth report (stack_depth).
            // SAFETY: the slab's KERNEL_STACK_PAGES pages above the guard are
            // init's stack, owned here; no thread runs on them yet.
            unsafe {
                stack_depth::paint(stack_floor, sched::KERNEL_STACK_PAGES * mm::PAGE_SIZE);
            }
            let thread_obj_ptr = kstack_top as *mut ThreadObject;
            let tcb_offset = core::mem::size_of::<ThreadObject>() as u64;
            let tcb_ptr =
                kstack_top.wrapping_add(tcb_offset) as *mut sched::thread::ThreadControlBlock;
            // Per-thread FPU/SIMD/V save area: its pages directly after the
            // wrapper page in the retyped slab, holding the initial extended
            // state, as thread creation writes it.
            let init_extended_area =
                block_virt.wrapping_add(sched::thread_slot::EXTENDED_OFFSET) as *mut u8;
            // SAFETY: init_extended_area starts on page 6 of the freshly-retyped
            // slab, and its `extended_area_bytes` (the boot CPU's
            // save-area size) follow it inside the slab, exclusively owned by
            // this init bootstrap.
            unsafe {
                arch::current::fpu::init_save_area(
                    init_extended_area,
                    sched::thread_slot::extended_area_bytes() as usize,
                );
            }

            // init maps a page there itself, before its first message that needs
            // it: the kernel records the address, as thread creation does.
            let init_ipc_buffer = mm::user_span::UserPage::new(init_protocol::INIT_IPC_BUFFER_VA)
                .unwrap_or_else(|_| fatal("init's IPC buffer address is no user page"));

            // Prepare saved CPU state for init: user entry point + kernel stack.
            let mut init_saved = arch::current::context::new_state(
                init_image.entry_point,
                kstack_top,
                init_layout.init_info_va, // forwarded to init's a0/rdi on first entry
                arch::ThreadKind::User,
            );
            arch::current::context::set_stack_floor(&mut init_saved, stack_floor);
            if let Some(stack) = init_shadow_stack
            {
                arch::current::context::set_shadow_stack(&mut init_saved, stack);
            }

            // SAFETY: tcb_ptr lies on page 5 of the freshly-retyped slab,
            // exclusively owned. CSpace is wired below (after take_root_cspace).
            unsafe {
                core::ptr::write(
                    tcb_ptr,
                    sched::thread::ThreadControlBlock {
                        state: sched::thread::ThreadState::Ready,
                        priority: core::sync::atomic::AtomicU8::new(sched::INIT_PRIORITY),
                        slice_remaining: sched::quantum_ticks(sched::INIT_PRIORITY),
                        lent_turn: core::sync::atomic::AtomicU64::new(0),
                        cpu_affinity: sched::AFFINITY_ANY,
                        resident_cpu: 0,
                        dispatched: core::sync::atomic::AtomicBool::new(false),
                        placement: crate::sched::thread::PlacementCounts::new(),
                        serves_reply_recv: core::sync::atomic::AtomicBool::new(false),
                        run_queue_next: None,
                        fair: crate::sched::run_queue::FairLink::OUT,
                        queued_on: core::sync::atomic::AtomicI16::new(-1),
                        #[cfg(debug_assertions)]
                        last_enqueue: None,
                        sched_lock: crate::sync::Spinlock::new(),
                        wake_pending: false,
                        park_started_clock: 0,
                        park_seq: core::sync::atomic::AtomicU32::new(0),
                        start_seq: 0,
                        hold: crate::sched::hold::HoldMark::None,
                        ipc_state: sched::thread::IpcThreadState::None,
                        ipc_msg: ipc::message::Message::default(),
                        reply_tcb: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                        park_disposition: core::sync::atomic::AtomicU8::new(
                            sched::thread::PARK_DISPOSITION_NONE,
                        ),
                        #[cfg(debug_assertions)]
                        park_episode: core::sync::atomic::AtomicU32::new(0),
                        #[cfg(debug_assertions)]
                        deposit_episode: core::sync::atomic::AtomicU32::new(0),
                        ipc_wait_next: None,
                        ipc_wait_prev: core::ptr::null_mut(),
                        ipc_wait_queue: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                        recv_park_slot: core::ptr::null(),
                        recv_round: 0,
                        fault_handlers: [const {
                            core::sync::atomic::AtomicPtr::new(core::ptr::null_mut())
                        };
                            crate::ipc::fault::FAULT_CLASSES],
                        fault_badges: [const { core::sync::atomic::AtomicU64::new(0) };
                            crate::ipc::fault::FAULT_CLASSES],
                        fault_outcome: core::sync::atomic::AtomicU8::new(0),
                        fault_redirect: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                        in_fault_delivery: false,
                        fault_delivery_class: 0,
                        fault_rebound: false,
                        upcall_pending: core::sync::atomic::AtomicBool::new(false),
                        upcall_cookie: core::sync::atomic::AtomicU64::new(0),
                        upcall_any_instruction: core::sync::atomic::AtomicBool::new(false),
                        run_limit: core::sync::atomic::AtomicU32::new(0),
                        run_count: core::sync::atomic::AtomicU32::new(0),
                        run_limit_pending: core::sync::atomic::AtomicBool::new(false),
                        pmu_reader: core::sync::atomic::AtomicBool::new(false),
                        is_user: true,
                        saved_state: init_saved,
                        kernel_stack_top: kstack_top,
                        guard_epoch: init_guard_epoch,
                        trap_frame: core::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
                        syscall_nr: core::sync::atomic::AtomicU64::new(u64::MAX),
                        address_space: init_as_ptr,
                        ipc_buffer: Some(init_ipc_buffer),
                        wakeup_value: 0,
                        wakeup_tag: 0,
                        iopb: core::ptr::null_mut(),
                        blocked_on_object: core::ptr::null_mut(),
                        cspace: core::ptr::null_mut(),
                        cspace_id: 0,
                        cspace_epoch: 0,
                        // Init's tid is the one intentionally-stable thread
                        // correlator (kept for early-boot log triage); idle
                        // threads and all dynamically-created threads draw a
                        // random tid via `alloc_thread_id`.
                        thread_id: 1,
                        context_saved: core::sync::atomic::AtomicU32::new(1),
                        wake_in_flight: core::sync::atomic::AtomicU32::new(0),
                        death_observers: sched::thread::DeathObserverChain::new(),
                        exit_reason: 0,
                        sleep_cpu: core::sync::atomic::AtomicU32::new(sched::thread::NO_SLEEP_CPU),
                        sleep_deadline: core::sync::atomic::AtomicU64::new(0),
                        sleep_node: crate::sched::deadline_heap::DeadlineNode::new(),
                        expiry_pins: core::sync::atomic::AtomicU32::new(0),
                        expiry_carry: crate::sched::thread::ExpiryCarry::new(),
                        extended: sched::thread::ExtendedState::from_raw(init_extended_area),
                        registry_cpu: 0,
                        registry: crate::sched::registry_list::RegistryLinks::new(),
                        idle_halts_mark_cpu: core::sync::atomic::AtomicU32::new(
                            sched::thread::NO_IDLE_HALTS_MARK,
                        ),
                        idle_halts_mark: core::sync::atomic::AtomicU64::new(0),
                        fair_ticks_mark_cpu: core::sync::atomic::AtomicU32::new(
                            sched::thread::NO_FAIR_TICKS_MARK,
                        ),
                        fair_ticks_mark: core::sync::atomic::AtomicU64::new(0),
                        late_ticks: crate::sched::late_tick::LateTickCursor::new(),
                        magic: sched::thread::TCB_MAGIC,
                    },
                );
            }
            // SAFETY: thread_obj_ptr is the wrapper page's base, kstack_top, in
            // the freshly-retyped slab, exclusively owned; the TCB written
            // above follows the ThreadObject, so the two do not overlap.
            unsafe {
                core::ptr::write(
                    thread_obj_ptr,
                    ThreadObject {
                        header: KernelObjectHeader::with_ancestor(
                            ObjectType::Thread,
                            cap::seed_header_nn(),
                        ),
                        tcb: tcb_ptr,
                        deferred_next: core::ptr::null_mut(),
                    },
                );
            }
            // Thread the init TCB onto the live-thread registry (watchdog
            // enumeration of Blocked waiters, #351; object-teardown stop
            // walk). Removed by `dealloc_object(Thread)` if init's Thread
            // cap is ever deleted/revoked.
            // SAFETY: tcb_ptr is the TCB written above, freshly constructed
            // and not yet on the registry.
            unsafe { sched::thread_registry::register(tcb_ptr) };
            seed.header.inc_ref();

            // SAFETY: thread_obj_ptr in-place; header at offset 0.
            let nn = unsafe {
                core::ptr::NonNull::new_unchecked(thread_obj_ptr.cast::<KernelObjectHeader>())
            };
            (nn, kstack_top, tcb_ptr)
        };

        // Mint a Thread cap for init's own thread (CONTROL right) into the root
        // CSpace. This must happen before take_root_cspace transfers ownership.
        let init_thread_cap_slot = {
            use cap::slot::ThreadRights;

            // SAFETY: ROOT_CSPACE initialized in Phase 7; single-threaded boot.
            let cs = unsafe { cap::root_cspace_mut() }
                .unwrap_or_else(|| fatal("ROOT_CSPACE missing for Thread cap"));
            cs.insert_cap_typed(ThreadRights::CONTROL, init_thread_obj_nn)
                .unwrap_or_else(|_| fatal("cannot insert init Thread cap"))
                .get()
        };

        kprintln!("init: thread cap={}", init_thread_cap_slot);

        // Mint a CSpace cap so init can create threads bound to its own CSpace
        // (e.g. a log-serving thread that shares init's capability namespace).
        // The wrapper `CSpaceKernelObject` was constructed alongside the
        // CSpace itself in Phase 7's `boot_retype_cspace` and is reachable
        // via `CSpace::kobj`.
        let init_cspace_cap_slot = {
            use cap::object::{CSpaceKernelObject, KernelObjectHeader};
            use cap::slot::CsRights;
            use core::ptr::NonNull;

            // SAFETY: ROOT_CSPACE initialized in Phase 7; single-threaded boot.
            let cs = unsafe { cap::root_cspace_mut() }
                .unwrap_or_else(|| fatal("ROOT_CSPACE missing for CSpace cap"));
            let cs_kobj_ptr: *mut CSpaceKernelObject = cs
                .kobj_ptr()
                .unwrap_or_else(|| fatal("ROOT_CSPACE wrapper not wired"));
            // SAFETY: cs_kobj_ptr is in-place inside the SEED slab; header at offset 0.
            let cs_nn = unsafe { NonNull::new_unchecked(cs_kobj_ptr.cast::<KernelObjectHeader>()) };
            // The self-cap takes over the CSpace's creation reference, the
            // kernel's hold on it through boot. Once init runs, the kernel
            // reaches the CSpace only through init's TCB, which, like every
            // thread's, holds no reference on it; the rest of Phase 9 reads it
            // before init can run, while this cap, inside it, still holds it.
            // From here the CSpace is an ordinary one whose count is its
            // capabilities (and syscall pins), so deleting the last of them
            // frees it and releases the caps it holds
            // (docs/process-lifecycle.md § Init reap).
            // `insert_cap` does not bump the refcount of the inserted object,
            // so no reference is taken here.
            cs.insert_cap_typed(
                CsRights::INSERT | CsRights::DELETE | CsRights::DERIVE,
                cs_nn,
            )
            .unwrap_or_else(|_| fatal("cannot insert init CSpace cap"))
            .get()
        };

        // Patch thread_cap and cspace_cap in the InitInfo page.
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "both writes are to fields of the InitInfo header at `info_page_virt`, which \
                      the single boot thread owns"
        )]
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "page alignment (4096) exceeds InitInfo alignment (8)"
        )]
        // SAFETY: info_page_virt points to a kernel-writable page (mapped
        // read-only in userspace but writable via the direct physical map);
        // single-threaded boot; the write is within the InitInfo struct bounds.
        unsafe {
            let info_ptr = info_page_virt.cast::<init_protocol::InitInfo>();
            (*info_ptr).thread_cap = u64::from(init_thread_cap_slot);
            (*info_ptr).cspace_cap = u64::from(init_cspace_cap_slot);
        }

        // Bind init's TCB to the root CSpace. The CSpace lives inside a SEED
        // slab and is held by init's self-cap minted above; the TCB's
        // pointer holds no reference. `take_root_cspace` clears
        // `ROOT_CSPACE` so no other code observes the pointer afterwards.
        // SAFETY: ROOT_CSPACE wired in Phase 7; single-threaded boot.
        let init_cspace_ptr = unsafe { cap::take_root_cspace() };
        if init_cspace_ptr.is_null()
        {
            fatal("ROOT_CSPACE missing");
        }
        // SAFETY: init_cspace_ptr is non-null (checked above) and names the
        // root CSpace, wired in Phase 7 and held by init's self-cap.
        let id = unsafe { (*init_cspace_ptr).id() };
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every write is to a field of init's TCB, which the single boot thread owns \
                      until init is enqueued"
        )]
        // SAFETY: init_tcb was just retyped above and is valid; single-threaded boot.
        unsafe {
            (*init_tcb).cspace = init_cspace_ptr;
            (*init_tcb).cspace_id = id;
            (*init_tcb).cspace_epoch = cap::registry_epoch(id);
        }

        // Zero every bootloader reclaim range before init can run: the last
        // kernel read of the BootInfo page (the framebuffer and the boot device above) and of the
        // reclaim array is behind this point, and the caps Phase 7 and 8 minted
        // over the ranges reach userspace once init is enqueued
        // (core/kernel/docs/initialization.md § Phase 9).
        // SAFETY: single-threaded Phase 9; nothing reads a recorded range after
        // this call, and init is not yet enqueued.
        unsafe { cap::scrub_reclaim_ranges(boot_info_phys) };

        // Start the reaper, which takes what threads hand it from init's first
        // syscall on. Init outranks it, so `sched::enter` dispatches init.
        // SAFETY: Phase 9 on the single boot thread, once; the scheduler is up
        // and the reaper's stack was allocated in Phase 4.
        unsafe { sched::reaper_thread::start() };

        // Enqueue init on the BSP scheduler at INIT_PRIORITY.
        {
            // SAFETY: CPU 0 is below CPU_COUNT, and its scheduler was
            // initialized in Phase 8.
            let sched = unsafe { sched::scheduler_for(0) };
            // SAFETY: init_tcb is the valid TCB built above. Beside it only
            // the reaper is queued, and the idle APs reach CPU 0's queue only through the
            // load balancer, which runs from `timer_tick` and so not before
            // `sched::enter` ends the boot transient (`BOOT_TRANSIENT_ACTIVE`),
            // after its dequeue of init: this is the single-threaded boot path.
            let linked = unsafe { sched.enqueue(init_tcb, sched::INIT_PRIORITY) };
            debug_assert!(linked, "boot: init enqueue skipped");
        }

        kprintln!("init: TCB tid=1 priority={}", sched::INIT_PRIORITY);
        // The stack top is a direct-map VA: serial-only, like the KASLR bases
        // (core/kernel/docs/cross-boundary-disclosure.md § Kernel console
        // diagnostics).
        kprintln_serial!("init: kernel stack top={init_kstack_top:#x}");

        // ── Boot-handover ledger ────────────────────────────────────────────
        // Report MemoryObject.available_bytes summed across every Memory cap in
        // init's CSpace, SEED's residual reserve (the unused part of the boot
        // footprint; nothing draws on it after boot), and the idle threads' and
        // the reaper's kernel stacks. The RAM accounting identity is defined in
        // docs/userspace-memory-model.md § Ownership Boundaries.
        // SAFETY: init_cspace_ptr is init's CSpace, held by init's self-cap
        // inside it. Init, though enqueued, cannot run before `sched::enter`
        // below (the idle APs' load balancer runs from `timer_tick`, which
        // returns at once until `sched::enter` ends the boot transient), so
        // nothing can delete that cap or change the slots while this reads
        // them.
        let cap_available_bytes = unsafe { cap::sum_memory_available_bytes(&*init_cspace_ptr) };
        let seed_available_bytes = cap::seed_memory_ref()
            .available_bytes
            .load(core::sync::atomic::Ordering::Acquire);
        let kstack_bytes = u64::from(boot_cpu_count)
            .saturating_add(1)
            .saturating_mul(KERNEL_STACK_BYTES);
        kprintln!(
            "ledger: at handoff, caps_available={} seed_available={} kstack_total={} cpus={} \
             kstack={}",
            klog::ByteSize(cap_available_bytes),
            klog::ByteSize(seed_available_bytes),
            klog::ByteSize(kstack_bytes),
            boot_cpu_count,
            klog::ByteSize((sched::KERNEL_STACK_PAGES * mm::PAGE_SIZE) as u64),
        );

        // Hand off to the scheduler. Never returns. APs are already
        // idle (Phase 8 brought them online).
        // SAFETY: the single boot thread, once, at the end of Phase 9: page
        // tables (Phase 3), per-CPU storage (Phase 4), and the scheduler
        // (Phase 8) are up, and init's TCB is enqueued on CPU 0 above.
        unsafe { sched::enter() };
    }

    // Test-mode divergence: kernel_entry is never called in host tests, but
    // the function must type-check as returning `!`.
    #[cfg(test)]
    arch::current::cpu::halt_loop()
}

// ── AP entry point ────────────────────────────────────────────────────────────

/// Entry point for Application Processor startup.
///
/// Called from the AP trampoline once the AP runs on the kernel page tables.
/// The AP arrives here with:
/// - x86-64 (after the PM32 → LM64 transition): RSP set to its idle thread
///   kernel stack top (loaded by the relay stub); RDI = `cpu_id`,
///   RSI = `ist1_top`, RDX = `ist2_top` (trampoline params).
/// - RISC-V (after the `satp` write): `sp` set to its idle thread kernel stack
///   top and `a0` = `cpu_id`; `ist1_top` and `ist2_top` carry no value and the
///   RISC-V `gdt::init_ap` ignores them.
///
/// Initialises per-CPU hardware state, announces the AP as ready, then enters
/// the idle loop via [`sched::ap_enter`].
///
/// # Preconditions
/// Runs on a fresh kernel stack. All Phase 3–8 globals (direct map, per-CPU
/// storage, scheduler, IDT) must have been set up by the BSP before this is called.
#[cfg(not(test))]
#[unsafe(no_mangle)]
pub extern "C" fn kernel_entry_ap(cpu_id: u32, ist1_top: u64, ist2_top: u64) -> !
{
    // A step is recorded as each stage below completes, for the boot CPU's report
    // should this AP not come online (`ap_step`); a record is one relaxed store.
    ap_step::record(ap_step::Step::Entered);

    // 1. Load per-CPU GDT + TSS with the idle thread's kernel stack as RSP0.
    //    Must come before percpu::init_ap because lgdt reloads all segment
    //    registers (including GS ← null selector), which may clear the GS
    //    shadow-register base. percpu::init_ap installs it afterward.
    // SAFETY: the idle stacks and IDLE_STACK_TOPS slab were allocated in Phase 4
    // (BSP, sched::init_storage) and the idle TCBs initialised in Phase 8
    // (sched::init); cpu_id < CPU_COUNT.
    let idle_stack_top = unsafe { sched::idle_stack_top_for(cpu_id as usize) };
    // SAFETY: per-CPU storage allocated in Phase 4 (BSP), from which init_ap
    // takes this AP's GDT+TSS; called once per AP during startup;
    // idle_stack_top from allocated idle thread.
    unsafe {
        arch::current::gdt::init_ap(cpu_id, idle_stack_top, ist1_top, ist2_top);
    }

    // 2. Install per-CPU GS-base (IA32_GS_BASE → &PER_CPU[cpu_id]).
    //    After gdt::init_ap reloaded GS with selector 0, the GS shadow-register
    //    base is 0. Write the MSR here to restore GS-relative addressing.
    // SAFETY: the PerCpuData slab was allocated in Phase 4 (sched::init_storage);
    // this AP's entry is not yet accessed by any other CPU; called once per AP
    // during startup.
    unsafe {
        percpu::init_ap(cpu_id);
    }
    // This AP runs on its idle stack until its first context switch, which
    // installs each incoming thread's floor itself.
    // SAFETY: init_ap installed this AP's per-CPU pointer above; the idle
    // stack is the one this AP runs on, and its pages lie below its top, so
    // the floor does not wrap.
    unsafe {
        percpu::set_kernel_stack_floor(idle_stack_top.wrapping_sub(KERNEL_STACK_BYTES));
    }
    ap_step::record(ap_step::Step::PerCpu);

    // 3. Load the BSP's shared IDT on this AP.
    // SAFETY: IDT initialized and populated in Phase 5 (BSP); all interrupt
    // handlers registered; IDT is shared across all CPUs (x86-64 arch).
    unsafe {
        arch::current::idt::load();
    }
    ap_step::record(ap_step::Step::TrapVector);

    // Hold this AP to the memory types the paging encoders select, as the
    // BSP did in Phase 1 (x86-64: IA32_PAT; riscv64: no-op). A CPU whose
    // write does not take halts here by name, and the BSP's wait for it then
    // halts the boot.
    // SAFETY: ring 0 / S-mode on this AP with interrupts disabled, once, before
    // it touches a page through a leaf with PWT or PCD set (its APIC comes
    // next).
    unsafe {
        arch::current::cpu::establish_memory_types(cpu_id);
    }
    ap_step::record(ap_step::Step::MemoryTypes);

    // 4. Software-enable local APIC and mask all LVT entries.
    // SAFETY: direct physical map active (Phase 3, BSP); APIC MMIO region
    // accessible; local APIC per-CPU configuration; called once per AP.
    unsafe {
        arch::current::interrupts::init_ap();
    }
    ap_step::record(ap_step::Step::InterruptController);

    // Disable, for user mode, the state the kernel does not switch on this
    // CPU (riscv64: its `sstateen0` and `senvcfg`; x86-64: no-op), as the BSP
    // did in Phase 5. A riscv64 hart without Ssstateen, or whose firmware keeps
    // either CSR from S-mode, halts here by name, and the BSP's wait for it
    // then halts the boot.
    // SAFETY: ring 0 / S-mode on this AP; `interrupts::init_ap` installed its
    // trap vector (and riscv64 sscratch) and `percpu::init_ap` its per-CPU
    // pointer, above.
    unsafe {
        arch::current::cpu::disable_unswitched_user_state();
    }
    ap_step::record(ap_step::Step::UserState);

    // Describe this AP's performance counters and leave its user counters
    // stopped, as the BSP did in Phase 5.
    // SAFETY: ring 0 / S-mode on this AP with interrupts disabled, once,
    // `percpu::init_ap` installed its per-CPU pointer and `interrupts::init_ap`
    // (riscv64) wrote its `scounteren`, above; it has not entered user mode.
    unsafe {
        perfmon::init_this_cpu(false);
    }
    ap_step::record(ap_step::Step::Perfmon);

    // Set this AP's per-CPU transient-execution controls of the selection the
    // BSP made in Phase 1 (x86-64: `IA32_SPEC_CTRL`, `EFER`,
    // `IA32_UARCH_MISC_CTL`, and AMD's `DE_CFG`; riscv64: no-op), before it
    // enters user mode.
    // SAFETY: ring 0 / S-mode on this AP, after the BSP's Phase 1
    // `select_mitigations`, with interrupts disabled and before its shadow
    // stack is enabled below.
    unsafe {
        arch::current::speculation::apply_mitigations_this_cpu();
    }
    ap_step::record(ap_step::Step::Mitigations);

    // Turn shadow stacks on for this AP when the BSP did, on its idle shadow
    // stack, before the timer enables interrupts. An AP without them halts
    // here: a thread migrates between CPUs with its shadow stack live.
    // `enable` returns without a `ret`, and this function never returns.
    if arch::current::shadow_stack::enabled()
    {
        // SAFETY: `cpu_id` is this AP's, below CPU_COUNT; Phase 4 has run.
        let cpu_pages = unsafe { sched::cpu_shadow_pages(cpu_id as usize) };
        // SAFETY: on this AP, at ring 0 / S-mode with interrupts disabled, on
        // its idle stack; the BSP laid out and converted its pages in Phase 4.
        let top = unsafe { arch::current::shadow_stack::prepare_ap(cpu_pages) };
        // SAFETY: after `prepare_ap`, which returned `top`, interrupts
        // disabled, from this function, which never returns.
        unsafe { arch::current::shadow_stack::enable(top) };
    }
    ap_step::record(ap_step::Step::ShadowStack);

    // 5. Configure SYSCALL/SYSRET MSRs (IA32_EFER.SCE, STAR, LSTAR, SFMASK).
    //    MSR writes are per-CPU; each AP must execute this.
    // SAFETY: running at ring 0; GDT loaded above; MSR configuration is
    // per-CPU; syscall entry handler already registered (Phase 5, BSP).
    unsafe {
        arch::current::syscall::init();
    }
    ap_step::record(ap_step::Step::Syscall);

    // 6. Start the per-CPU preemption timer (1 ms, matching BSP).
    //    x86-64: programs the local APIC timer using the BSP's calibrated rate.
    //    RISC-V: arms this hart's `stimecmp` using the BSP's stored tick period.
    // SAFETY: local APIC/interrupt delivery initialized above; timer IRQ
    // handler registered (Phase 5, BSP); per-CPU timer configuration.
    unsafe {
        arch::current::timer::init_ap(1_000);
    }
    ap_step::record(ap_step::Step::Timer);

    // Arm this AP's hardlockup detector now that its timer runs, as the BSP
    // did after its own.
    // SAFETY: ring 0 / S-mode on this AP, once, after `perfmon::init_this_cpu`
    // and `timer::init_ap` above, before it enters user mode.
    unsafe {
        perfmon::arm_this_cpu(false);
    }
    ap_step::record(ap_step::Step::Hardlockup);

    // Enable hardware address-space tags on this AP (x86-64 sets CR4.PCIDE;
    // RISC-V probes its ASID width). Must precede this AP's first tagged
    // activate in the scheduler. If this CPU provides fewer tags than the pool
    // the BSP configured, the tagged path could load a tag past this hart's
    // tag-field width (RISC-V: a too-narrow ASID), aliasing address spaces —
    // a fatal heterogeneity. (`< num_tags` also covers a CPU with no tags at
    // all; on x86 enable_tagged_tlb returns 4096 or 0, so only 0 trips it.)
    // SAFETY: ring 0 / S-mode; kernel root active; once per AP, before any
    // tagged activate.
    let ap_hw_tags = unsafe { arch::current::paging::enable_tagged_tlb() };
    if mm::tag_allocator::tagging_enabled() && ap_hw_tags < mm::tag_allocator::num_tags()
    {
        fatal("AP provides fewer hardware TLB tags than the BSP configured");
    }
    ap_step::record(ap_step::Step::TaggedTlb);

    // SAFETY: cpu_id is this AP's logical index, below CPU_COUNT; the APIC id
    // slab was filled in Phase 4 and is read-only after it.
    let hw_id = unsafe { percpu::apic_id_for(cpu_id as usize) };
    ap_step::record(ap_step::Step::Announce);
    kprintln!("smp: AP {} (hardware id {:#x}) online", cpu_id, hw_id);

    // Capture this AP's entropy self-test sample. The AP's generator seeds
    // lazily from the pool (already seeded in Phase 5) on this first draw.
    entropy::init_ap();
    ap_step::record(ap_step::Step::Entropy);

    // Record this AP's core key for the sibling rings the BSP links once every
    // AP is online.
    // SAFETY: on this AP, cpu_id below CPU_COUNT, once, after Phase 4's
    // topology::init_storage and before the APS_READY increment below, which
    // the BSP's Acquire wait pairs with before it links the rings.
    unsafe {
        topology::record_this_cpu(cpu_id);
    }

    // 7. Notify the BSP that this AP is ready.
    APS_READY.fetch_add(1, Ordering::Release);

    // 8. Enter idle loop (never returns).
    // SAFETY: once, on this AP and its idle stack (installed by the trampoline),
    // with its logical index cpu_id, after steps 1-6 set up its GDT/TSS, IDT,
    // interrupt controller, and syscall entry.
    unsafe { sched::ap_enter(cpu_id) }
}

/// Report an AP that did not come online within `AP_ONLINE_BUDGET_US`: its
/// index and hardware id, the last bring-up step it recorded (`ap_step`), and,
/// where the firmware records a start (riscv64 SBI HSM), its state of the
/// hart (core/kernel/docs/initialization.md § Phase 8).
#[cfg(not(test))]
fn report_ap_not_online(cpu_idx: usize, hw_id: u32)
{
    let step = ap_step::last().map_or("unknown", ap_step::Step::name);
    let waited_ms = AP_ONLINE_BUDGET_US / 1_000;
    match arch::current::ap_trampoline::firmware_start_status(hw_id)
    {
        Some(Ok(status)) => kprintln!(
            emergency: "smp: CPU did not come online, cpu={} hardware_id={:#x} waited={} ms step={} hart_status={:#x}",
            cpu_idx,
            hw_id,
            waited_ms,
            step,
            status
        ),
        Some(Err(error)) => kprintln!(
            emergency: "smp: CPU did not come online, cpu={} hardware_id={:#x} waited={} ms step={} hart_status_err={}",
            cpu_idx,
            hw_id,
            waited_ms,
            step,
            error
        ),
        None => kprintln!(
            emergency: "smp: CPU did not come online, cpu={} hardware_id={:#x} waited={} ms step={}",
            cpu_idx,
            hw_id,
            waited_ms,
            step
        ),
    }
}

/// Emit a fatal error message and halt.
///
/// Used for unrecoverable post-console errors. Prints the message then halts
/// permanently. Never returns.
pub(crate) fn fatal(msg: &str) -> !
{
    fatal_args(format_args!("{msg}"))
}

/// Emit a fatal error message formatted from `args` and halt, as [`fatal`]
/// does, for a message that carries values.
pub(crate) fn fatal_args(args: core::fmt::Arguments<'_>) -> !
{
    kprintln_direct!(emergency: "FATAL: {}", args);
    arch::current::cpu::halt_loop();
}

/// The init image's valid segments, `segments[..segment_count]`. A count past
/// the table is a bootloader defect the boot cannot recover from.
#[cfg(not(test))]
fn init_segments(image: &boot_protocol::InitImage) -> &[boot_protocol::InitSegment]
{
    image
        .segments
        .get(..image.segment_count as usize)
        .unwrap_or_else(|| fatal("init segment count exceeds the segment table"))
}

/// The address `pages` pages above `base`, inside a span the kernel reserved;
/// halts naming `what` if the sum wraps, which no reserved span reaches.
#[cfg(not(test))]
fn pages_above(base: u64, pages: usize, what: &str) -> u64
{
    (pages as u64)
        .checked_mul(PAGE_BYTES)
        .and_then(|offset| base.checked_add(offset))
        .unwrap_or_else(|| fatal(what))
}

/// PIE init support (#39): when the bootloader flags init as `ET_DYN`, draw
/// a load bias from the entropy pool (window-base fallback when unseeded —
/// unreachable in practice, the pool seeds in Phase 5), validate the biased
/// placement, apply the image's `RELATIVE` relocations through the direct
/// map, and return the image with biased segment VAs and entry point.
/// `ET_EXEC` images pass through untouched. Any relocation failure is
/// fatal: an unrelocated init is corrupt, not degraded.
#[cfg(not(test))]
fn pie_rebase_init_image(mut image: boot_protocol::InitImage) -> boot_protocol::InitImage
{
    if image.flags & boot_protocol::INIT_IMAGE_FLAG_PIE == 0
    {
        return image;
    }

    let bias = if entropy::is_seeded()
    {
        let mut bytes = [0u8; 8];
        entropy::fill_bytes(&mut bytes);
        process_layout::choose_image_bias(u64::from_le_bytes(bytes))
    }
    else
    {
        kprintln!(warn: "init: image bias at window base, reason=entropy-unseeded");
        process_layout::IMAGE_WINDOW.base
    };

    let segments = init_segments(&image);
    let mut span_min = u64::MAX;
    let mut span_end = 0u64;
    for seg in segments
    {
        let Some(seg_end) = seg.virt_addr.checked_add(seg.size)
        else
        {
            fatal("PIE init segment wraps the address space");
        };
        span_min = span_min.min(seg.virt_addr);
        span_end = span_end.max(seg_end);
    }
    if !process_layout::validate_image_placement(bias, span_min, span_end)
    {
        fatal("PIE init image placement invalid");
    }

    match mm::init_reloc::apply(segments, bias, image.rela_phys, image.rela_size)
    {
        Ok(count) => kprintln!("init: PIE bias={:#x} relocations={}", bias, count),
        Err(msg) => fatal(msg),
    }

    // The placement check above keeps every biased segment below the end of
    // the image zone, so no segment's sum wraps; the entry point is not
    // placement-checked, so its sum can. Every sum is checked, and a wrap
    // halts the boot.
    let overflow = "PIE init bias wraps the address space";
    let count = segments.len();
    for seg in image.segments.iter_mut().take(count)
    {
        seg.virt_addr = seg
            .virt_addr
            .checked_add(bias)
            .unwrap_or_else(|| fatal(overflow));
    }
    image.entry_point = image
        .entry_point
        .checked_add(bias)
        .unwrap_or_else(|| fatal(overflow));

    // PT_GNU_RELRO: seal the relocated GOT / .data.rel.ro pages read-only.
    if let Err(msg) = mm::init_reloc::apply_relro(
        &mut image.segments,
        &mut image.segment_count,
        bias,
        image.relro_vaddr,
        image.relro_size,
    )
    {
        fatal(msg);
    }
    image
}

// Kernel `.text` bounds (linker-provided) for the panic backtrace scan.
// Provided by the linker script; only their addresses are taken.
#[cfg(not(test))]
unsafe extern "C" {
    static __text_start: u8;
    static __text_end: u8;
}

/// Set once the BSP per-CPU subsystem is initialized (after `percpu::init_bsp`),
/// gating [`panic_context_dump`]'s per-CPU reads. A panic before this point keeps
/// the banner-only behaviour and cannot fault inside the handler.
#[cfg(not(test))]
static PANIC_DUMP_READY: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Best-effort panic context: CPU, current thread, the frame of its last entry
/// from user mode, and a kernel-text stack scan. For a panic inside a syscall
/// the frame is that syscall's, showing its number and arguments, separating a
/// panic reached from corrupted syscall register arguments from a deterministic
/// kernel bug; for a panic in an interrupt or exception taken from user mode
/// that publishes its frame it is that entry's frame. The x86-64 entries that
/// publish none (the NMI, `#DF`, `#MC`;
/// core/kernel/docs/arch-interface.md § `trap_frame`) leave `trap_frame` naming
/// the last publishing entry's frame, which may be stale or overwritten by the
/// later entry's stack pushes. Serial-only / lock-bypassing, mirroring the panic
/// banner. Skips entirely until the per-CPU subsystem is initialized
/// (`PANIC_DUMP_READY`); after that every read is null-checked or stack-bounded,
/// so the dump cannot fault.
///
/// # Safety
/// Called only from the panic handler.
#[cfg(not(test))]
unsafe fn panic_context_dump()
{
    // Bail before per-CPU GS-base/tp and the scheduler slabs exist: a pre-init
    // panic would otherwise fault in `current_cpu()` / `current_tcb()` /
    // `scheduler_for()` (the last re-entering this handler → unbounded recursion).
    // The banner is already printed by the caller, so it is not lost.
    if !PANIC_DUMP_READY.load(core::sync::atomic::Ordering::Acquire)
    {
        return;
    }
    let cpu = arch::current::cpu::current_cpu();
    // SAFETY: current_tcb may be null very early in boot; checked before deref.
    let cur = unsafe { crate::syscall::current_tcb() };
    if cur.is_null()
    {
        // SAFETY: panic path; lock-bypassing serial write.
        unsafe {
            console::print_panic(
                klog::Level::Emergency,
                format_args!("  context: cpu={cpu} thread=none"),
            );
        }
        return;
    }
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every read is of a field of the live TCB at `cur`, each always valid to read"
    )]
    // SAFETY: cur non-null; thread_id / trap_frame / kernel_stack_top are
    // always valid to read on a live TCB.
    let (tid, tf, stack_top) = unsafe {
        (
            (*cur).thread_id,
            (*cur)
                .trap_frame
                .load(core::sync::atomic::Ordering::Relaxed),
            (*cur).kernel_stack_top,
        )
    };
    // SAFETY: panic path; lock-bypassing serial write.
    unsafe {
        console::print_panic(
            klog::Level::Emergency,
            format_args!("  context: cpu={cpu} tid={tid}"),
        );
    }
    if !tf.is_null()
    {
        // The frame of the thread's last publishing entry from user mode: an
        // in-flight syscall's, or an interrupt's or exception's taken from
        // user mode that publishes its frame
        // (core/kernel/docs/arch-interface.md § `trap_frame`), so it is
        // reported as the user frame, with the registers a syscall would carry
        // its arguments in. A panic on an x86-64 entry that publishes none
        // (the NMI, `#DF`, `#MC`) reads the last publishing entry's
        // frame, which may be stale or overwritten.
        // SAFETY: a non-null trap_frame names a frame on this thread's kernel
        // stack, and this is that thread's own CPU, so nothing writes the
        // frame while it is read; arg/instruction_pointer are plain field
        // reads of it.
        let frame = unsafe { &*tf };
        let ip = frame.instruction_pointer();
        // The syscall number is the dispatcher's stamp on the TCB: the frame's
        // number register is overwritten by a returned result on x86-64.
        // SAFETY: cur non-null; `syscall_nr` is a Relaxed load of the live
        // TCB's stamp.
        let nr = unsafe {
            (*cur)
                .syscall_nr
                .load(core::sync::atomic::Ordering::Relaxed)
        };
        let (a0, a1, a2) = (frame.arg(0), frame.arg(1), frame.arg(2));
        // SAFETY: panic path; lock-bypassing serial write.
        unsafe {
            console::print_panic(
                klog::Level::Emergency,
                format_args!(
                    "  last user entry: ip={ip:#x} syscall_nr={nr} args=[{a0:#x}, {a1:#x}, {a2:#x}]"
                ),
            );
        }
    }
    // SAFETY: cur non-null; kernel_stack_top bounds the scan to mapped stack.
    unsafe { backtrace_scan(stack_top) };
}

/// Halt unless the direct map leaves out the handoff stack's guard page (when
/// Phase 3 found one, `mm::paging::handoff_guard_phys`), each of the
/// `cpu_count` idle stacks' guard pages, and on riscv64 each SSE stack's
/// (`arch::riscv64::sse::check_guards`), then report the guard-table reserve
/// (`mm::stack_guard`).
#[cfg(not(test))]
fn check_stack_guards(cpu_count: usize)
{
    if mm::paging::handoff_guard_phys().is_some_and(mm::stack_guard::is_mapped)
    {
        fatal("the handoff stack's guard page is mapped");
    }
    for cpu in 0..cpu_count
    {
        // SAFETY: cpu < CPU_COUNT, and sched::init built the idle TCBs.
        let top = unsafe { sched::idle_stack_top_for(cpu) };
        // The guard page lies directly below the stack's pages, inside the
        // slab Phase 4 allocated, so the subtraction does not wrap.
        let guard = mm::paging::virt_to_phys(top)
            .wrapping_sub(KERNEL_STACK_BYTES)
            .wrapping_sub(PAGE_BYTES);
        if mm::stack_guard::is_mapped(guard)
        {
            fatal("an idle stack's guard page is mapped");
        }
    }
    #[cfg(target_arch = "riscv64")]
    arch::current::sse::check_guards(cpu_count);
    kprintln!(
        "stack guards: {} of {} guard tables left",
        mm::stack_guard::remaining_frames(),
        mm::stack_guard::seeded_frames()
    );
}

/// Scan the current kernel stack for words in the kernel `.text` range and print
/// them as probable return addresses (resolve offline with addr2line against the
/// kernel ELF). Frame pointers are not forced (opt-level = 2 in both profiles;
/// opt-level = 1 under `cargo xtask build --debug kernel`), so this is a heuristic
/// scan, not an exact unwind. Bounded by `stack_top` (the top of the thread's
/// kernel stack), so it covers every live frame whatever the stack's size, and
/// read-only, so it cannot fault during the panic; `MAX_HITS` caps the output.
/// A stack pointer outside the thread's `KERNEL_STACK_PAGES` stack prints no
/// scan.
///
/// # Safety
/// `stack_top` must be the current thread's `kernel_stack_top`.
#[cfg(not(test))]
unsafe fn backtrace_scan(stack_top: u64)
{
    // A diagnostic output cap; it bounds no capacity.
    const MAX_HITS: usize = 24;

    #[expect(
        clippy::cast_possible_truncation,
        reason = "usize is 64-bit on every Seraph target, so the stack-pointer value always fits"
    )]
    let sp = crate::arch::current::cpu::current_stack_pointer() as usize;

    let text_start = core::ptr::addr_of!(__text_start) as usize;
    let text_end = core::ptr::addr_of!(__text_end) as usize;
    let top = usize::try_from(stack_top).unwrap_or(usize::MAX);
    // A panic taken on another stack (an IST stack, or the boot stack before
    // the first thread runs) has no frames between `sp` and this thread's
    // stack top; scanning that gap could read unmapped memory.
    let on_stack = top
        .checked_sub(sp)
        .is_some_and(|depth| depth != 0 && depth <= sched::KERNEL_STACK_PAGES * mm::PAGE_SIZE);
    let Some(start) = sp.checked_next_multiple_of(8).filter(|_| on_stack)
    else
    {
        return;
    };
    // SAFETY: panic path; lock-bypassing serial write.
    unsafe {
        console::print_panic(klog::Level::Emergency, format_args!("  backtrace:"));
    }
    let text_words = (start..top)
        .step_by(8)
        // SAFETY: addr in [sp, stack_top) is mapped kernel stack; 8-byte aligned.
        .map(|addr| unsafe { *(addr as *const usize) })
        .filter(|val| (text_start..text_end).contains(val))
        .take(MAX_HITS);
    for val in text_words
    {
        // SAFETY: panic path; lock-bypassing serial write.
        unsafe {
            console::print_panic(klog::Level::Emergency, format_args!("    {val:#018x}"));
        }
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(info: &PanicInfo) -> !
{
    // Use panic_write_fmt (serial-only, lock-bypassing) instead of kprintln!.
    // kprintln! goes through the kernel log's lock and CONSOLE_LOCK; if the
    // panic occurred inside a print (or anywhere else that holds either),
    // using kprintln! here would deadlock. panic_write_fmt force-stores the lock and writes
    // directly to serial, which is always safe.
    //
    // The kernel log records no reader has acknowledged come first, read
    // without the log's lock, so the lines before the panic precede it.
    klog::flush(klog::FlushOut::Panic);
    // A blank line first, so the report starts on a line of its own after a
    // line another CPU left half written.
    // SAFETY: panic handler runs once per panic; panic_write_fmt bypasses
    // CONSOLE_LOCK to avoid deadlock; writes directly to serial port.
    unsafe { console::panic_write_fmt(format_args!("\n")) };
    if let Some(loc) = info.location()
    {
        // SAFETY: as for the blank line; print_panic writes through
        // panic_write_fmt.
        unsafe {
            console::print_panic(
                klog::Level::Emergency,
                format_args!("PANIC at {}:{}: {}", loc.file(), loc.line(), info.message()),
            );
        }
    }
    else
    {
        // SAFETY: as for the blank line; print_panic writes through
        // panic_write_fmt.
        unsafe {
            console::print_panic(
                klog::Level::Emergency,
                format_args!("PANIC: {}", info.message()),
            );
        }
    }
    // Best-effort context: CPU, current thread, its last user-mode entry frame,
    // and a kernel-text stack scan (see `panic_context_dump`).
    // SAFETY: panic path; every read inside is bounded / null-checked.
    unsafe {
        panic_context_dump();
    }
    arch::current::cpu::halt_loop();
}
