// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/varstore.rs

//! The firmware variable store's flash on QEMU `q35` with OVMF, for
//! `integration::varstore_isolation`.
//!
//! QEMU maps OVMF's two pflash units contiguously below 4 GiB, the code image
//! at the top and the variable store directly below it, so the store's
//! firmware volume starts at 4 GiB less the size of the whole flash: 4 MiB for
//! the OVMF builds the project's launches find first, 2 MiB for the older
//! ones. QEMU's `pc` pflash is one 8-bit CFI device, so each command and each
//! data byte is one byte write, as OVMF's `QemuFlash` driver writes them.

/// Physical bases at which the store's firmware volume may start, the 4 MiB
/// flash's first.
pub const STORE_BASES: &[u64] = &[0xFFC0_0000, 0xFFE0_0000];

/// Bytes mapped from the base: the firmware volume header and the variable
/// store behind it, which OVMF's 4 MiB builds size at 256 KiB and its 2 MiB
/// builds at 56 KiB. The store's own header gives its end, which must fall
/// inside the window.
pub const WINDOW_BYTES: u64 = 0x4_0000;

/// CFI command bytes.
const CMD_CLEAR_STATUS: u8 = 0x50;
const CMD_BYTE_PROGRAM: u8 = 0x10;
const CMD_READ_ARRAY: u8 = 0xFF;

/// The status register's ready bit.
const STATUS_READY: u8 = 0x80;

/// Reads of the status register made, for each byte, before giving up waiting
/// for the ready bit; QEMU's flash is ready at the first.
const STATUS_POLLS: u32 = 100_000;

/// Program `value` into the flash word at `va`, one byte at a time with the
/// CFI byte-program command, each waited on for the ready bit, then return
/// the flash to read-array mode, as OVMF's flash driver writes. Returns the
/// four status bytes read last, the first byte's in the low byte.
///
/// # Safety
/// `va` is the address of a four-byte-aligned word of a live mapping of the
/// store's flash, which the caller reaches only through raw volatile accesses.
pub unsafe fn program_word(va: u64, value: u32) -> u32
{
    let mut status = [0u8; 4];
    for ((lane, byte), last) in (0u64..).zip(value.to_le_bytes()).zip(&mut status)
    {
        // `lane` is below 4 and `va` is word-aligned, so the sum is a byte
        // of the same word.
        let at = va.wrapping_add(lane) as *mut u8;
        // SAFETY: `at` is a byte of the caller's aligned word of the live
        // flash mapping (caller contract). A write the device or the platform
        // refuses faults the writing thread.
        unsafe { at.write_volatile(CMD_CLEAR_STATUS) };
        // SAFETY: as above.
        unsafe { at.write_volatile(CMD_BYTE_PROGRAM) };
        // SAFETY: as above.
        unsafe { at.write_volatile(byte) };
        for _ in 0..STATUS_POLLS
        {
            // SAFETY: as above; in status mode the byte reads as the status.
            *last = unsafe { at.read_volatile() };
            if *last & STATUS_READY == STATUS_READY
            {
                break;
            }
        }
    }
    // SAFETY: as above, at the word's first byte.
    unsafe { (va as *mut u8).write_volatile(CMD_READ_ARRAY) };
    u32::from_le_bytes(status)
}
