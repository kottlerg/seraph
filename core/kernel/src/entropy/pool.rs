// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/entropy/pool.rs

//! Central entropy pool.
//!
//! A single forward-secure sponge that accumulates entropy from every source
//! (firmware boot seed, hardware RNG, timing jitter, the VMGENID GUID where
//! present, and the bytes `SYS_ENTROPY_CONTRIBUTE` passes) and hands seed
//! material to the per-CPU generators. Guarded
//! by a leaf spinlock; its locking and non-exposure invariants are specified
//! in `core/kernel/docs/entropy.md` § Central pool and multi-source mixing.
//!
//! The raw pool is never exposed: callers absorb into it or draw *seed* bytes,
//! and consumer-facing output comes only from the per-CPU generators.

use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

use super::sponge::Prng;
use crate::sync::Spinlock;

static POOL_LOCK: Spinlock = Spinlock::new();
static POOL_PTR: AtomicPtr<Prng> = AtomicPtr::new(core::ptr::null_mut());

/// Set once the pool has absorbed its initial seed and may be drawn from.
static SEEDED: AtomicBool = AtomicBool::new(false);

/// Publish the buddy-allocated pool storage. Called once from `init_storage`.
pub fn install(ptr: *mut Prng)
{
    POOL_PTR.store(ptr, Ordering::Release);
}

/// Absorb `data` into the pool. No-op before [`install`]. Safe from process
/// context only (takes the pool lock).
pub fn absorb(data: &[u8])
{
    let ptr = POOL_PTR.load(Ordering::Acquire);
    if ptr.is_null()
    {
        return;
    }
    // SAFETY: `saved` is passed verbatim to the `unlock_raw` below.
    let saved = unsafe { POOL_LOCK.lock_raw() };
    // SAFETY: `ptr` was published by `install` over buddy-allocated storage
    // sized for one `Prng`; the pool lock, held here, serialises all pool
    // access.
    unsafe {
        (*ptr).absorb(data);
    }
    // SAFETY: `saved` is the value the `lock_raw` above returned.
    unsafe {
        POOL_LOCK.unlock_raw(saved);
    }
}

/// Absorb each part of `mix` into the pool, then draw `seed` from it, in one
/// hold of the pool lock: a reseed's whole use of the pool.
///
/// # Panics
/// Debug-asserts the pool was installed; drawing before `init_storage` is a
/// kernel bug.
pub fn mix_and_draw_seed(mix: &[&[u8]], seed: &mut [u8])
{
    // SAFETY: `saved` is passed verbatim to the `unlock_raw` below.
    let saved = unsafe { POOL_LOCK.lock_raw() };
    // SAFETY: the pool lock is held.
    unsafe { mix_and_draw_seed_locked(mix, seed) };
    // SAFETY: `saved` is the value the `lock_raw` above returned.
    unsafe {
        POOL_LOCK.unlock_raw(saved);
    }
}

/// [`mix_and_draw_seed`] without spinning on the pool lock.
///
/// Returns `false` when the lock is contended; the pool and `seed` are
/// untouched.
///
/// # Panics
/// As [`mix_and_draw_seed`].
pub fn try_mix_and_draw_seed(mix: &[&[u8]], seed: &mut [u8]) -> bool
{
    // SAFETY: on `Some`, `saved` is passed verbatim to the `unlock_raw` below.
    let Some(saved) = (unsafe { POOL_LOCK.try_lock_raw() })
    else
    {
        return false;
    };
    // SAFETY: the pool lock is held.
    unsafe { mix_and_draw_seed_locked(mix, seed) };
    // SAFETY: `saved` is the value the `try_lock_raw` above returned.
    unsafe {
        POOL_LOCK.unlock_raw(saved);
    }
    true
}

/// The body of both seed draws.
///
/// # Safety
/// The caller holds [`POOL_LOCK`].
unsafe fn mix_and_draw_seed_locked(mix: &[&[u8]], seed: &mut [u8])
{
    let ptr = POOL_PTR.load(Ordering::Acquire);
    debug_assert!(!ptr.is_null(), "entropy pool drawn before install");
    // SAFETY: `ptr` was published by `install` over buddy-allocated storage
    // sized for one `Prng`; the pool lock, which the caller holds, serialises
    // all pool access.
    let pool = unsafe { &mut *ptr };
    for part in mix
    {
        pool.absorb(part);
    }
    pool.fill(seed);
}

/// Mark the pool seeded (initial entropy absorbed).
pub fn mark_seeded()
{
    SEEDED.store(true, Ordering::Release);
}

/// Whether the pool holds its initial seed and may be drawn from.
pub fn is_seeded() -> bool
{
    SEEDED.load(Ordering::Acquire)
}
