// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/arch/x86_64/mod.rs

//! x86-64 register-file layout, as `SYS_THREAD_READ_REGS` fills it, with the
//! registers a syscall reads, the exit reason of a store page fault, an illegal
//! instruction, and the process name of the machine's RTC driver.

/// Bytes of the register file.
pub const REGS_SIZE: usize = syscall_abi::REGS_X86_64_SIZE;

/// Byte offset of the instruction pointer in the register file.
pub const IP_OFFSET: usize = syscall_abi::REGS_X86_64_IP_OFFSET;

/// Byte offset of the register a `syscall` instruction takes the syscall
/// number in (`rax`).
pub const SYSCALL_NR_OFFSET: usize = syscall_abi::REGS_X86_64_RAX_OFFSET;

/// Byte offset of the register a `syscall` instruction takes the first
/// argument in (`rdi`).
pub const SYSCALL_ARG0_OFFSET: usize = syscall_abi::REGS_X86_64_RDI_OFFSET;

/// Byte offset of the register a `syscall` instruction returns its primary
/// result in (`rax`).
pub const SYSCALL_RET_OFFSET: usize = syscall_abi::REGS_X86_64_RAX_OFFSET;

/// Byte offsets of the registers a `syscall` instruction takes its first four
/// arguments in (`rdi`, `rsi`, `rdx`, `r10`), in the order the register file
/// holds `rax`, `rbx`, `rcx`, `rdx`, `rsi`, `rdi`, `rbp` and `r8` to `r15`.
pub const SYSCALL_ARGS_OFFSETS: [usize; 4] = [SYSCALL_ARG0_OFFSET, 4 * 8, 3 * 8, 9 * 8];

/// The software breakpoint a debugger plants in a text: `int3`.
pub const BREAKPOINT: [u8; 1] = [0xCC];

/// How far before the instruction pointer of a thread blocked in a syscall its
/// `syscall` instruction (`0F 05`) starts: the frame holds the address past
/// it.
pub const SYSCALL_INSN_BEFORE_IP: u64 = 2;

/// The bytes of a `syscall` instruction.
pub const SYSCALL_INSN: &[u8] = &[0x0F, 0x05];

/// The alignment an instruction may start at.
pub const SYSCALL_INSN_ALIGN: usize = 1;

/// The exit reason's offset from `EXIT_FAULT_BASE` for a store to an
/// unmapped page: the page-fault vector, `#PF` (14).
pub const STORE_PAGE_FAULT: u64 = 14;

/// The RTC driver's process name: its install path, which devmgr creates it
/// with as its `argv[0]`.
pub const RTC_DRIVER_NAME: &[u8] = b"/system/services/drivers/cmos-rtc";

/// Whether the machine has a power button, which ends a sleep asked for without
/// a delay: QEMU's q35 has one.
pub const HAS_POWER_BUTTON: bool = true;

/// Whether a sleep resets the IOMMU, so that its driver must set it up anew
/// after the wake: QEMU resets every device of its q35.
pub const SLEEP_RESETS_IOMMU: bool = true;

/// What the IOMMU driver logs, in order, when it sets the units and their
/// interrupt remapping table up anew (`services/drivers/iommu/vtd`).
pub const IOMMU_ANEW: &[&str] = &["units translating", "interrupt remapping set up"];

/// What it logs when it finds both as the instance before it left them.
pub const IOMMU_ADOPTED: &[&str] = &["units adopted", "interrupt remapping adopted"];

/// Execute `ud2`, which raises `#UD`; the thread never returns from it.
pub fn illegal_instruction() -> !
{
    loop
    {
        // SAFETY: `ud2` raises the exception and does nothing else: it has no
        // operands and touches no memory or stack or flag. The trap is the intended
        // effect.
        unsafe {
            core::arch::asm!("ud2", options(nomem, nostack, preserves_flags));
        }
    }
}
