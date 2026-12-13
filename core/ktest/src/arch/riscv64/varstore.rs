// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/varstore.rs

//! The firmware variable store's flash on QEMU `virt`, for
//! `integration::varstore_isolation`.
//!
//! The riscv64 EDK2 keeps its variable store in `virt`'s second pflash unit
//! and writes it from S-mode itself. The unit is two 16-bit CFI devices side
//! by side on a 32-bit bus, so each command is written in both halves of a
//! word, as EDK2's `VirtNorFlashDxe` writes them.

/// Physical bases at which the store's firmware volume may start: QEMU
/// `virt`'s second pflash unit (its first, at `0x2000_0000`, holds the
/// read-only code image).
pub const STORE_BASES: &[u64] = &[0x2200_0000];

/// Bytes of the unit mapped: the firmware volume header and the variable
/// store behind it, which the riscv64 EDK2 sizes at 256 KiB.
pub const WINDOW_BYTES: u64 = 0x4_0000;

/// CFI command words, each command in both halves.
const CMD_CLEAR_STATUS: u32 = 0x0050_0050;
const CMD_WORD_PROGRAM: u32 = 0x0040_0040;
const CMD_READ_ARRAY: u32 = 0x00FF_00FF;

/// The status register's ready bit, in both halves.
const STATUS_READY: u32 = 0x0080_0080;

/// Reads of the status register made before giving up waiting for the ready
/// bit; QEMU's flash is ready at the first.
const STATUS_POLLS: u32 = 100_000;

/// Program `value` into the flash word at `va` with the CFI word-program
/// command, wait for the ready bit, and return the flash to read-array mode,
/// as EDK2's flash driver writes a word. Returns the status word read last.
///
/// # Safety
/// `va` is the address of a four-byte-aligned word of a live mapping of the
/// store's flash, which the caller reaches only through raw volatile accesses.
pub unsafe fn program_word(va: u64, value: u32) -> u32
{
    let word = va as *mut u32;
    // SAFETY: `word` is an aligned word of the live flash mapping (caller
    // contract). A write the device or the platform refuses faults the
    // writing thread.
    unsafe { word.write_volatile(CMD_CLEAR_STATUS) };
    // SAFETY: as above.
    unsafe { word.write_volatile(CMD_WORD_PROGRAM) };
    // SAFETY: as above.
    unsafe { word.write_volatile(value) };
    let mut status = 0u32;
    for _ in 0..STATUS_POLLS
    {
        // SAFETY: as above; in status mode the word reads as the status.
        status = unsafe { word.read_volatile() };
        if status & STATUS_READY == STATUS_READY
        {
            break;
        }
    }
    // SAFETY: as above.
    unsafe { word.write_volatile(CMD_READ_ARRAY) };
    status
}
