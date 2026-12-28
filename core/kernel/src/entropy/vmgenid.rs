// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/entropy/vmgenid.rs

//! VM Generation ID (VMGENID) snapshot-resume detector.
//!
//! The hypervisor rewrites a 16-byte GUID in guest RAM whenever the VM's
//! execution history forks (snapshot resume, restore, clone) — with the
//! vCPUs paused, before any of them runs again. A resumed snapshot replays
//! the entropy pool and every per-CPU generator, so two clones would emit
//! identical streams until a reseed; the GUID is the detection channel that
//! forces that reseed before any post-resume output.
//!
//! Detection is per-draw and per-CPU through [`read_guid`] (a volatile read
//! of the 16 GUID bytes through the direct map); the detection model is specified
//! in [entropy.md](../../docs/entropy.md) § Whole-VM-snapshot detection (VMGENID).
//! Every CPU's timer tick additionally polls the GUID purely for observability
//! ([`poll_log`]); the draw path never depends on it, and it takes no lock
//! except the kernel log's and the console's when logging a change.
//!
//! The GUID's physical address is discovered by the bootloader (QEMU VMGENID
//! SSDT scan; see `abi/boot-protocol` v13, `BootInfo.vmgenid_paddr`) and is
//! zero when absent — riscv64 today, or non-QEMU hosts. Absence degrades to
//! the time-budget reseed bound in [`super::reseed_policy`].

use core::sync::atomic::{AtomicU64, Ordering};

use super::pool;

/// Kernel VA of the live GUID (via the direct map). Zero until [`init`]
/// arms detection; zero forever when the platform has no VMGENID.
static GUID_VA: AtomicU64 = AtomicU64::new(0);

/// The generation [`poll_log`] last saw, as two little-endian words, since the
/// VMGENID GUID is 128 bits. Written at Phase 5 single-threaded boot and by
/// the ticks that find a change ([`claim_change`]).
static LAST_SEEN: [AtomicU64; 2] = [AtomicU64::new(0), AtomicU64::new(0)];

/// Arm snapshot detection. Phase 5, BSP, after paging (direct map live) and
/// pool install; `paddr` was ceiling-checked against the physical memory
/// span at `BootInfo` capture. Zero = no VMGENID; detection stays disarmed.
///
/// Absorbs the initial GUID into the pool: with QEMU `guid=auto` this is a
/// free 128-bit host-random boot source.
pub fn init(paddr: u64)
{
    if paddr == 0
    {
        return;
    }
    let va = crate::mm::paging::phys_to_virt(paddr);
    let guid = read_at(va);
    pool::absorb(&guid);
    let (lo, hi) = split(&guid);
    LAST_SEEN[0].store(lo, Ordering::Relaxed);
    LAST_SEEN[1].store(hi, Ordering::Relaxed);
    GUID_VA.store(va, Ordering::Release);
    crate::kprintln_serial!("entropy: vmgenid armed, paddr={paddr:#x}");
}

/// The live GUID, or `None` when detection is disarmed.
#[inline]
pub fn read_guid() -> Option<[u8; 16]>
{
    let va = GUID_VA.load(Ordering::Acquire);
    if va == 0
    {
        return None;
    }
    Some(read_at(va))
}

/// Volatile read of the 16 GUID bytes at kernel VA `va`, one byte at a time:
/// the GUID is a byte string, and nothing guarantees `va` a wider alignment.
///
/// The hypervisor rewrites the GUID only while the vCPUs are paused, so a
/// torn read cannot occur in practice; if one ever did, the per-draw compare
/// self-heals — the next draw still mismatches and reseeds again.
#[inline]
fn read_at(va: u64) -> [u8; 16]
{
    let guid = va as *const u8;
    core::array::from_fn(|i| {
        // SAFETY: `va` was derived by `init` from a BootInfo physical address
        // whose 16 bytes were validated against the physical memory span; the
        // direct map covers them for the kernel's lifetime, and `i < 16`.
        unsafe { core::ptr::read_volatile(guid.wrapping_add(i)) }
    })
}

fn split(guid: &[u8; 16]) -> (u64, u64)
{
    let mut lo = [0u8; 8];
    let mut hi = [0u8; 8];
    lo.copy_from_slice(&guid[..8]);
    hi.copy_from_slice(&guid[8..]);
    (u64::from_le_bytes(lo), u64::from_le_bytes(hi))
}

/// Read the generation with `read`, and return whether `seen` did not hold it
/// and the caller is the one to log that: of the CPUs whose ticks poll one
/// change, exactly one. A poll that finds no change only loads.
///
/// `seen` is read before the generation: a poll the change interrupts between
/// the two reads the new generation, or finds the old one in both, and never
/// takes the old one for a change after another CPU stored the new one. The
/// low word, stored last, decides a change that moves it, so the CPU that finds
/// it moved already finds the high one stored too.
fn claim_change(seen: &[AtomicU64; 2], read: impl FnOnce() -> (u64, u64)) -> bool
{
    let [seen_lo, seen_hi] = seen;
    let old_lo = seen_lo.load(Ordering::Acquire);
    let old_hi = seen_hi.load(Ordering::Acquire);
    let (lo, hi) = read();
    if lo != old_lo
    {
        seen_hi.store(hi, Ordering::Relaxed);
        return seen_lo
            .compare_exchange(old_lo, lo, Ordering::Release, Ordering::Relaxed)
            .is_ok();
    }
    hi != old_hi
        && seen_hi
            .compare_exchange(old_hi, hi, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// Timer-tick observability hook: log once per generation change, from the
/// first tick any CPU takes after it. A tick that finds no change reads the
/// GUID and [`LAST_SEEN`] and writes nothing.
///
/// Interrupt context, with no lock held: lock-free except the locks `kprintln`
/// takes on the (once-per-resume) change path. The reseed guarantee never
/// depends on this poll; the draw path performs its own compare.
pub fn poll_log()
{
    let va = GUID_VA.load(Ordering::Acquire);
    if va == 0
    {
        return;
    }
    if claim_change(&LAST_SEEN, || split(&read_at(va)))
    {
        crate::kprintln!(notice: "entropy: VM generation change detected");
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn seen(lo: u64, hi: u64) -> [AtomicU64; 2]
    {
        [AtomicU64::new(lo), AtomicU64::new(hi)]
    }

    #[test]
    fn a_change_of_either_word_is_claimed_once()
    {
        // Defect caught: a change of one half of the GUID missed, or one logged
        // again at every later tick.
        for now in [(1, 9), (9, 2), (9, 9)]
        {
            let s = seen(1, 2);
            assert!(!claim_change(&s, || (1, 2)), "no change");
            assert!(claim_change(&s, || now), "{now:?}");
            assert!(!claim_change(&s, || now), "{now:?} again");
        }
    }

    #[test]
    fn a_poll_that_meets_another_cpus_claim_logs_nothing()
    {
        // Defect caught: two CPUs whose ticks poll one change both logging it.
        // The other CPU's whole poll falls between this one's reads.
        for now in [(1, 9), (9, 2), (9, 9)]
        {
            let s = seen(1, 2);
            let claimed = claim_change(&s, || {
                assert!(claim_change(&s, || now), "{now:?}");
                now
            });
            assert!(!claimed, "{now:?}");
        }
    }
}
