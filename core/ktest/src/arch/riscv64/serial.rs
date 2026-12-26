// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/serial.rs

//! RISC-V serial UART for ktest: the QEMU virt MMIO 16550 (`0x1000_0000`)
//! through an `Mmio` cap and `mmio_map`. `crate::serial` owns the ready flag
//! and the line framing.

use init_protocol::{CapType, InitInfo};

/// QEMU virt UART physical address.
pub const UART_PHYS: u64 = 0x1000_0000;

/// Virtual address where the UART MMIO page is mapped.
///
/// Below ktest's scratch bands and every `process_layout` window, and
/// distinct from every other ktest fixed VA.
pub(crate) const SERIAL_VA: u64 = 0x3000_0000;

/// Current UART virtual base (set after `mmio_map`).
// Written once, by `init`, before ktest starts any other thread; only read
// after, by whichever thread uses the UART.
static mut UART_VA: u64 = 0;

/// UART register offsets.
const TX: usize = 0;
const LSR: usize = 5;

/// Initialise MMIO serial output; returns whether the UART is ready.
///
/// Finds the `Mmio` cap for the UART, maps it into `aspace_cap`, then
/// programs the UART to 8N1. The UART is memory-mapped, so `_thread_cap`
/// (the x86-64 port-binding target) is unused here.
///
/// # Safety
/// Must be called once, from the main thread, after `InitInfo` is mapped.
pub unsafe fn init(info: &InitInfo, aspace_cap: u64, _thread_cap: u64) -> bool
{
    let Some((slot, size)) = find_uart_cap(info)
    else
    {
        return false; // no UART Mmio cap — serial stays uninitialised
    };
    // The whole region is mapped from SERIAL_VA, so it must end below the
    // main thread's IPC page (crate docs § Scratch VAs).
    if size > init_protocol::INIT_IPC_BUFFER_VA - SERIAL_VA
    {
        return false;
    }

    // SAFETY: `aspace_cap` is ktest's own address space; the span from
    // SERIAL_VA ends below the main thread's IPC page (checked above), in a range
    // no other ktest mapping and no Rust object uses, and this once-only call
    // is its sole mapper.
    // The UART accessors below reach the mapping only through raw volatile
    // loads and stores from `UART_VA`, never a reference, and SERIAL_VA
    // serves nothing else for ktest's lifetime (`mmio_map` § Safety).
    if unsafe { syscall::mmio_map(aspace_cap, slot, SERIAL_VA, 0) }.is_err()
    {
        return false;
    }

    // SAFETY: single-threaded; mmio_map succeeded.
    unsafe { UART_VA = SERIAL_VA };

    // SAFETY: UART_VA points to a valid MMIO mapping.
    unsafe { serial_hw_init() };
    true
}

/// The `CSpace` slot and byte size of the `Mmio` cap whose base is the UART,
/// if `InitInfo` carries one.
fn find_uart_cap(info: &InitInfo) -> Option<(u64, u64)>
{
    crate::init_info::descriptors(info)
        .iter()
        .find(|d| d.cap_type == CapType::Mmio && d.aux0 == UART_PHYS)
        .map(|d| (d.slot, d.aux1))
}

/// Program the 16550 UART to 8N1 (minimal re-init; QEMU pre-configures it).
///
/// # Safety
/// `UART_VA` must point to a valid MMIO mapping.
unsafe fn serial_hw_init()
{
    // SAFETY: UART_VA set by init after successful mmio_map.
    let base = unsafe { UART_VA } as *mut u8;
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to a 16550 register at a constant offset in the UART page \
                  mapped at `UART_VA`"
    )]
    // SAFETY: UART MMIO region is mapped and writable; volatile writes
    // configure the 16550 registers.
    unsafe {
        core::ptr::write_volatile(base.add(1), 0x00); // IER = 0
        core::ptr::write_volatile(base.add(3), 0x80); // DLAB = 1
        core::ptr::write_volatile(base.add(0), 0x01); // divisor low = 1
        core::ptr::write_volatile(base.add(1), 0x00); // divisor high = 0
        core::ptr::write_volatile(base.add(3), 0x03); // 8N1, DLAB = 0
        core::ptr::write_volatile(base.add(2), 0x00); // FCR = 0 (no FIFO)
    }
}

/// The UART's APLIC source on QEMU's virt machine (`UART0_IRQ`).
pub const UART_IRQ: u32 = 10;

/// UART interrupt-enable register offset, and its THRI bit
/// (transmit-holding-register-empty interrupt enable).
const IER: usize = 1;
const IER_THRI: u8 = 0x02;

/// Raise one UART transmit-empty interrupt: clear IER, then set its THRI bit.
/// The holding register is empty whenever ktest is not writing, so setting
/// THRI asserts the line again.
///
/// Called only once [`init`] has returned `true`.
pub fn raise_tx_interrupt()
{
    // SAFETY: UART_VA set during init; IER is a register in the mapped region.
    let base = unsafe { UART_VA } as *mut u8;
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to a 16550 register at a constant offset in the UART page \
                  mapped at `UART_VA`"
    )]
    // SAFETY: as above; volatile writes program the 16550 IER.
    unsafe {
        core::ptr::write_volatile(base.add(IER), 0x00);
        core::ptr::write_volatile(base.add(IER), IER_THRI);
    }
}

/// Let the thread `thread_cap` names call [`raise_tx_interrupt`]: nothing to
/// grant, since the UART page is mapped in ktest's address space, which every
/// ktest thread shares. Returns `true`.
pub fn grant_tx_interrupt(_thread_cap: u64) -> bool
{
    true
}

/// Disable every UART interrupt source (IER = 0), the state [`init`] leaves.
pub fn quiet_tx_interrupt()
{
    // SAFETY: UART_VA set during init; IER is a register in the mapped region.
    let base = unsafe { UART_VA } as *mut u8;
    // SAFETY: IER is at a constant offset inside the mapped UART page.
    let ier = unsafe { base.add(IER) };
    // SAFETY: `ier` is the IER register of the mapped UART.
    unsafe { core::ptr::write_volatile(ier, 0x00) };
}

/// Write a single byte, spinning until the transmit buffer is empty.
///
/// Called only once [`init`] has returned `true`.
pub fn write_byte(byte: u8)
{
    // SAFETY: UART_VA set during init; single-threaded.
    let base = unsafe { UART_VA } as *mut u8;

    // SAFETY: LSR is at constant offset 5 inside the mapped UART page.
    let lsr = unsafe { base.add(LSR) };
    // Spin on LSR bit 5 (THRE).
    // SAFETY: LSR is a status register in the MMIO region.
    while unsafe { core::ptr::read_volatile(lsr) } & 0x20 == 0
    {}

    // SAFETY: TX is at constant offset 0 inside the mapped UART page.
    let tx = unsafe { base.add(TX) };
    // SAFETY: THRE set; writing to TX register transmits the byte.
    unsafe { core::ptr::write_volatile(tx, byte) };
}
