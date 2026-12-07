// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/mod.rs

//! RISC-V 64-bit architecture module for the kernel.

#[cfg(not(test))]
pub mod aia;
pub mod aia_encoding;
pub mod ap_trampoline;
pub mod console;
pub mod context;
pub mod cpu;
pub mod encoding;
#[cfg(not(test))]
pub mod entropy;
pub mod fpu;
pub mod gdt;
pub mod idt;
pub mod interrupts;
pub mod paging;
pub mod platform;
pub mod pmu;
pub mod sbi;
pub mod shadow_stack;
pub mod speculation;
#[cfg(not(test))]
pub mod sse;
pub mod syscall;
pub mod timer;
pub mod trap_frame;

/// Architecture name string for use in diagnostic output.
pub const ARCH_NAME: &str = "riscv64";

/// ELF machine type of the init image; selects the `RELATIVE` relocation
/// type when Phase 9 applies init's `.rela.dyn` fix-ups (`mm::init_reloc`).
pub const EXPECTED_ELF_MACHINE: u16 = elf::EM_RISCV;

/// Largest interrupt id the IRQ id range admits: the last id of the interrupt id
/// space ([`ROOT_IRQ_COUNT`]). An id is source `id - gsi_base` of the APLIC domain
/// that implements it (`abi/boot-protocol/README.md` § riscv64 Interrupt Ids).
/// `SYS_IRQ_REGISTER` refuses an id outside `MIN_IRQ_ID..=MAX_IRQ_ID`; within it,
/// `irq::register` refuses an id no usable domain implements (`aia::route`).
pub const MAX_IRQ_ID: u32 = ROOT_IRQ_COUNT - 1;

/// Minimum valid interrupt id. Id 0 is no domain's source: a domain's source 0
/// is reserved and never wired to a real device, and the lowest `gsi_base` is 0.
pub const MIN_IRQ_ID: u32 = 1;

/// RISC-V has no I/O port space: no root `IoPort` capability is minted and
/// the `sys_ioport_*` syscalls return `NotSupported`.
pub const HAS_IO_PORTS: bool = false;

/// RISC-V exposes SBI firmware; one root `SbiControl` capability is minted.
pub const HAS_SBI: bool = true;

/// Width of the root `Interrupt` range capability minted at Phase 7, the
/// interrupt id space: 32768 ids, the x86-64 width, which holds 32 APLIC domains
/// (`boot_protocol::MAX_APLICS`) of the specification's 1023 sources each; most
/// platforms implement far fewer. The cap spans ids no APLIC domain implements; a
/// split can name them, `SYS_IRQ_REGISTER` refuses them with `InvalidArgument`, and
/// the teardown of a cap naming one leaves the routing table and the APLICs
/// untouched. The kernel refuses a domain whose ids pass it (`aia::init_bsp`).
pub const ROOT_IRQ_COUNT: u32 = 32768;

const _: () = assert!(
    (boot_protocol::MAX_APLICS as u64) * (aia_encoding::APLIC_MAX_SOURCES as u64)
        < (ROOT_IRQ_COUNT as u64),
    "the interrupt id space holds MAX_APLICS domains of the most sources"
);

/// A thread's I/O permission bitmap and its page-sized parts (re-exported from
/// gdt for architecture-independent code: `ThreadControlBlock` and the
/// port-binding table).
pub use gdt::{IOPB_PART_BYTES, IOPB_PARTS, ThreadIopb};

/// Forward a sanctioned SBI call to M-mode firmware, mapping any SBI error to a
/// generic failure. Cap-rights enforcement happens in the neutral
/// `syscall::sbi` handler before this is reached.
///
/// # Safety
/// `extension` is one `syscall::sbi::sbi_required_right` sanctions
/// (docs/capability-model.md § `SbiControl` (RISC-V only), Kernel floor).
#[cfg(not(test))]
pub unsafe fn sbi_forward(
    extension: u64,
    function: u64,
    a0: u64,
    a1: u64,
    a2: u64,
) -> Result<u64, ()>
{
    // SAFETY: the extension is a sanctioned one (contract): System Reset,
    // CPPC or Base. The SBI specification gives each only functions whose
    // arguments name no address and that change no state the kernel manages:
    // a system reset or shutdown, a read or write of a processor performance
    // register, a read of the firmware's version and extensions. A function ID
    // the firmware does not implement returns SBI_ERR_NOT_SUPPORTED. The
    // caller's function and arguments therefore meet sbi_call's contract. The
    // floor admits every function of a sanctioned extension, so this rests on
    // the specification defining none that takes an address.
    let ret = unsafe { sbi::sbi_call(extension, function, a0, a1, a2) };
    if ret.error != 0
    {
        return Err(());
    }
    Ok(ret.value)
}

/// Allocate the riscv64 per-CPU tables sized to `cpu_count`: each CPU's IMSIC
/// EID row (`aia::init_eid_storage`), which halts the boot when the bootloader
/// reported no IMSIC, and each CPU's SSE record and guarded SSE stack
/// (`sse::init_storage`). Called from `sched::init_per_cpu_storage` in Phase
/// 4, after `kernel_mmio` is captured and before Phase 5 brings up AIA.
#[cfg(not(test))]
pub fn init_ap_percpu_storage(cpu_count: usize, allocator: &mut crate::mm::BuddyAllocator)
{
    aia::init_eid_storage(cpu_count, allocator);
    sse::init_storage(cpu_count, allocator);
}

// MMIO regions that must be direct-mapped during Phase 3 page-table setup
// are supplied by [`platform::collect_mmio_direct_map_regions`], which always
// returns 0 entries on RISC-V: the APLIC, the IMSIC and the UART on the QEMU
// `virt` machine sit below the RAM ceiling, inside the [0, ceiling) span the
// large-page direct map already covers.
