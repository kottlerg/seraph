// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/boot/src/stack.rs

//! The bootloader's own stack.
//!
//! `efi_main` allocates [`ALLOC_PAGES`] pages of `EfiBootServicesData`,
//! paints them with [`PAINT`], and runs the rest of the boot on the top
//! [`STACK_PAGES`] of them; the lowest page is a painted band below the stack.
//! The firmware's stack is used only by `efi_main`'s own frame and the
//! allocation call: a firmware may keep live data within a few KiB below the
//! stack it enters an image on (core/boot/docs/uefi-environment.md § Stack).
//!
//! Right before the handoff, [`report`] reads the paint back and logs the
//! deepest the stack reached. Use that reaches the band halts the boot; use
//! above [`WARN_BYTES`] halts a debug build and is a warning in a release
//! build, so that growth fails CI's debug boots long before it reaches the
//! bound.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::bprintln;
use crate::error::BootError;
use crate::uefi::{EfiBootServices, EfiHandle, EfiSystemTable, allocate_boot_services_pages};

/// The function `efi_main` runs the boot in on the stack
/// (`arch::current::run_on_stack`).
pub type Entry = extern "efiapi" fn(EfiHandle, *mut EfiSystemTable) -> !;

/// Pages of the stack the boot runs on: 128 KiB, the stack the UEFI
/// specification guarantees an image during boot services, and the bound
/// `core/boot/clippy.toml`'s frame threshold is a quarter of.
pub const STACK_PAGES: usize = 32;

/// Painted pages below the stack. Use that reaches them is an overflow.
const BAND_PAGES: usize = 1;

/// Pages of the allocation: the band, then the stack.
pub const ALLOC_PAGES: usize = STACK_PAGES + BAND_PAGES;

/// Bytes of the stack, the band excluded.
pub const STACK_BYTES: usize = STACK_PAGES * 4096;

/// Bytes of the allocation.
const ALLOC_BYTES: usize = ALLOC_PAGES * 4096;

/// Words of the allocation.
const ALLOC_WORDS: usize = ALLOC_BYTES / core::mem::size_of::<u64>();

/// The peak above which [`report`] halts a debug build and warns in a release
/// build: half the stack, so that the boot's use doubling is caught while it
/// still fits.
pub const WARN_BYTES: usize = STACK_BYTES / 2;

/// The word every word of the allocation holds until the boot writes it.
pub const PAINT: u64 = 0xB007_57AC_B007_57AC;

/// Physical base of the allocation, 0 while the boot runs on the firmware's
/// stack. Written once by [`allocate`]; the bootloader is single-threaded.
static BASE: AtomicU64 = AtomicU64::new(0);

/// What a peak means for the boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict
{
    /// At or below [`WARN_BYTES`].
    Within,
    /// Above [`WARN_BYTES`], within the stack.
    OverWarning,
    /// Into the band below the stack.
    Overflow,
}

/// The count of leading words, from the allocation's lowest, that still hold
/// [`PAINT`].
pub fn untouched_words(words: impl IntoIterator<Item = u64>) -> usize
{
    words.into_iter().take_while(|&word| word == PAINT).count()
}

/// The deepest use, in bytes from the top of the allocation, when its lowest
/// `untouched` words still hold the paint.
pub fn peak_bytes(untouched: usize) -> usize
{
    ALLOC_BYTES.saturating_sub(untouched.saturating_mul(core::mem::size_of::<u64>()))
}

/// The verdict on a peak of `peak` bytes.
pub fn verdict(peak: usize) -> Verdict
{
    if peak > STACK_BYTES
    {
        Verdict::Overflow
    }
    else if peak > WARN_BYTES
    {
        Verdict::OverWarning
    }
    else
    {
        Verdict::Within
    }
}

/// Allocate and paint the stack; return its top, or `None` when the firmware
/// has no pages for it and the boot stays on the firmware's stack.
///
/// # Safety
/// `bs` must be valid boot services, before `ExitBootServices`; call once.
pub unsafe fn allocate(bs: *mut EfiBootServices) -> Option<u64>
{
    // SAFETY: forwarded caller contract.
    let base = unsafe { allocate_boot_services_pages(bs, ALLOC_PAGES) }.ok()?;
    let words = base as *mut u64;
    for i in 0..ALLOC_WORDS
    {
        // SAFETY: i < ALLOC_WORDS, so the offset stays inside the allocation.
        let word = unsafe { words.add(i) };
        // SAFETY: `word` is an aligned word of the ALLOC_PAGES page-aligned,
        // identity-mapped pages AllocatePages returned to this allocation;
        // nothing uses them yet.
        unsafe { word.write_volatile(PAINT) };
    }
    BASE.store(base, Ordering::Relaxed);
    // ALLOC_BYTES of allocated RAM end at or below the top of the address
    // space; a wrap would leave the boot on the firmware's stack.
    base.checked_add(ALLOC_BYTES as u64)
}

/// The base of the allocation, or `None` while the boot runs on the
/// firmware's stack.
pub fn base() -> Option<u64>
{
    match BASE.load(Ordering::Relaxed)
    {
        0 => None,
        base => Some(base),
    }
}

/// Log the deepest the stack reached and judge it (§ module doc). Runs on the
/// stack it reads, after `ExitBootServices`, right before the handoff.
///
/// # Errors
/// [`BootError::StackPeak`] when the use reached the band, or, in a debug
/// build, passed [`WARN_BYTES`].
pub fn report() -> Result<(), BootError>
{
    let Some(base) = base()
    else
    {
        return Ok(());
    };
    let words = base as *const u64;
    let untouched = untouched_words((0..ALLOC_WORDS).map(|i| {
        // SAFETY: i < ALLOC_WORDS, so the offset stays inside the allocation.
        let word = unsafe { words.add(i) };
        // SAFETY: `word` is an aligned word of the allocation, identity-mapped
        // and owned by the boot until the handoff. The scan stops at the
        // deepest word the boot wrote, so it reads only paint and that one
        // word, none of them a reference's referent; volatile, since the
        // compiler sees no write to them.
        unsafe { word.read_volatile() }
    }));
    let peak = peak_bytes(untouched);
    bprintln!(
        "[--------] boot: stack peak={} size={}",
        byte_size::ByteSize(peak as u64),
        byte_size::ByteSize(STACK_BYTES as u64)
    );
    match verdict(peak)
    {
        Verdict::Within => Ok(()),
        Verdict::OverWarning if !cfg!(debug_assertions) =>
        {
            bprintln!(
                "[--------] boot: WARNING: stack peak above warn={}",
                byte_size::ByteSize(WARN_BYTES as u64)
            );
            Ok(())
        }
        Verdict::OverWarning => Err(BootError::StackPeak {
            peak,
            bound: WARN_BYTES,
        }),
        Verdict::Overflow => Err(BootError::StackPeak {
            peak,
            bound: STACK_BYTES,
        }),
    }
}

#[cfg(test)]
mod tests
{
    use super::{
        ALLOC_BYTES, ALLOC_PAGES, ALLOC_WORDS, PAINT, STACK_BYTES, STACK_PAGES, Verdict,
        WARN_BYTES, peak_bytes, untouched_words, verdict,
    };

    // Defect caught: an allocation with no band below the stack, so an
    // overflow is indistinguishable from use that fills the stack exactly.
    #[test]
    fn the_band_lies_below_a_128_kib_stack()
    {
        assert_eq!(STACK_BYTES, 128 * 1024);
        assert_eq!(ALLOC_PAGES, STACK_PAGES + 1);
        assert_eq!(ALLOC_BYTES, STACK_BYTES + 4096);
        const { assert!(WARN_BYTES < STACK_BYTES) };
    }

    // Defect caught: a scan that counts paint above the deepest written word
    // (a frame that left a word unwritten), so the peak reads shallower than
    // the use.
    #[test]
    fn the_scan_stops_at_the_deepest_written_word()
    {
        let mut words = vec![PAINT; ALLOC_WORDS];
        assert_eq!(untouched_words(words.iter().copied()), ALLOC_WORDS);
        assert_eq!(peak_bytes(ALLOC_WORDS), 0);
        // The boot wrote the top 3 words, then one word deeper, skipping one.
        let top = ALLOC_WORDS - 1;
        words[top] = 1;
        words[top - 1] = 2;
        words[top - 2] = 3;
        words[top - 4] = 4;
        let untouched = untouched_words(words.iter().copied());
        assert_eq!(untouched, ALLOC_WORDS - 5);
        assert_eq!(peak_bytes(untouched), 5 * 8);
        assert_eq!(peak_bytes(0), ALLOC_BYTES);
    }

    // Defect caught: a peak into the band judged within the stack, or a peak
    // that fills the stack exactly judged an overflow; a warn bound that
    // fires at the bound rather than past it.
    #[test]
    fn the_verdict_turns_at_the_warn_bound_and_at_the_band()
    {
        assert_eq!(verdict(0), Verdict::Within);
        assert_eq!(verdict(WARN_BYTES), Verdict::Within);
        assert_eq!(verdict(WARN_BYTES + 8), Verdict::OverWarning);
        assert_eq!(verdict(STACK_BYTES), Verdict::OverWarning);
        assert_eq!(verdict(STACK_BYTES + 8), Verdict::Overflow);
        assert_eq!(verdict(ALLOC_BYTES), Verdict::Overflow);
        // A word written just inside the band.
        let mut words = vec![PAINT; ALLOC_WORDS];
        words[4096 / 8 - 1] = 0;
        assert_eq!(
            verdict(peak_bytes(untouched_words(words.iter().copied()))),
            Verdict::Overflow
        );
    }
}
