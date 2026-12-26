// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/entropy/mod.rs

//! Kernel entropy subsystem and per-CPU CSPRNG.
//!
//! Provides the kernel-internal source of randomness: a multi-source entropy
//! pool feeding per-CPU forward-secure generators, with a small draw API for
//! in-kernel consumers (ASLR and identifier randomization) and the userspace
//! `SYS_GETRANDOM` syscall (`core/kernel/docs/entropy.md` § Draw API and
//! consumers). A boot-time self-test exercises the draw path on
//! every CPU. The design and threat model are specified in
//! `core/kernel/docs/entropy.md`.
//!
//! Layering:
//! - [`sponge`] — forward-secure duplex PRNG over the Keccak-f[1600]
//!   permutation (FIPS 202) of `crypto::keccak`.
//! - [`pool`] — central multi-source entropy pool (seed authority).
//! - [`cpurng`] — per-CPU generators reseeded from the pool.
//! - [`reseed_policy`] — pure reseed decision function.
//! - [`jitter`] — per-CPU interrupt-time jitter accumulator.
//! - [`vmgenid`] — VM Generation ID snapshot-resume detector.
//! - [`health`] — NIST SP 800-90B continuous health tests gating the hardware RNG.
//! - [`selftest`] — boot-time power-on self-test of the per-CPU generators.
//!
//! The sponge, health tests, reseed policy and per-CPU generators are pure and
//! host-testable; the pool, jitter source, VMGENID detector, self-test, and
//! draw API are hardware-coupled and compiled only for the kernel target.

pub mod cpurng;
pub mod health;
pub mod reseed_policy;
pub mod sponge;

#[cfg(not(test))]
pub mod jitter;
#[cfg(not(test))]
pub mod pool;
#[cfg(not(test))]
pub mod selftest;
#[cfg(not(test))]
pub mod vmgenid;

#[cfg(not(test))]
mod imp
{
    use core::sync::atomic::{AtomicPtr, Ordering};

    use super::cpurng::{CpuRng, Inputs};
    use super::sponge::Prng;
    use super::{jitter, pool, vmgenid};
    use crate::mm::BuddyAllocator;

    static CPURNG_PTR: AtomicPtr<CpuRng> = AtomicPtr::new(core::ptr::null_mut());

    /// Allocate the per-CPU generators, the central pool, the per-CPU jitter
    /// accumulators, and the self-test sample slab from the buddy allocator.
    /// Phase 4; must precede [`init`]. Called exactly once.
    pub fn init_storage(cpu_count: u32, allocator: &mut BuddyAllocator)
    {
        let n = cpu_count as usize;

        let rng_ptr =
            crate::sched::alloc_per_cpu_slab::<CpuRng>(super::cpurng::CPURNG_SLAB, n, allocator);
        for cpu in 0..n
        {
            // SAFETY: the slab covers n slots and cpu < n, so the offset stays
            // inside it.
            let slot = unsafe { rng_ptr.add(cpu) };
            // SAFETY: `slot` is a slab slot, aligned for `CpuRng`; the write
            // replaces its (already valid) zero-fill in place with the const
            // `CpuRng::new()`.
            unsafe {
                core::ptr::write(slot, CpuRng::new());
            }
        }
        CPURNG_PTR.store(rng_ptr, Ordering::Release);

        let pool_ptr = crate::sched::alloc_zeroed_slab::<Prng>(
            core::mem::size_of::<Prng>(),
            allocator,
            "ENTROPY_POOL",
        );
        // SAFETY: slab covers one Prng; Prng::new() is const.
        unsafe {
            core::ptr::write(pool_ptr, Prng::new());
        }
        pool::install(pool_ptr);

        jitter::init_storage(n, allocator);
        super::selftest::init_storage(n, allocator);
    }

    /// Seed the pool from all available sources and open the draw API. Phase 5,
    /// BSP, after the cycle counter is available. Called exactly once.
    ///
    /// `boot_seed` is the conditioned early-boot seed the bootloader drew from
    /// the firmware (empty when no source produced one; see
    /// `core/kernel/docs/entropy.md`).
    /// `vmgenid_paddr` is the VMGENID GUID physical address (zero when absent);
    /// it is armed before `mark_seeded` per `core/kernel/docs/entropy.md`
    /// § Boot wiring and lifecycle.
    pub fn init(boot_seed: &[u8], vmgenid_paddr: u64)
    {
        seed_pool_from_sources(boot_seed);
        vmgenid::init(vmgenid_paddr);
        pool::mark_seeded();
        super::selftest::capture(crate::arch::current::cpu::current_cpu() as usize);
        mark_stale_current_cpu();
    }

    /// Per-AP entry hook (Phase 8). The AP's generator seeds lazily on its
    /// first draw; this captures its self-test sample.
    pub fn init_ap()
    {
        super::selftest::capture(crate::arch::current::cpu::current_cpu() as usize);
        mark_stale_current_cpu();
    }

    /// Mark the calling CPU's generator stale so its next fill performs a
    /// mandatory reseed, decoupling the first consumer draw from the boot-time
    /// pool the self-test capture drew from (`core/kernel/docs/entropy.md`
    /// § Boot-time entropy).
    fn mark_stale_current_cpu()
    {
        with_this_cpu_rng(|rng, _| rng.mark_stale());
    }

    /// Mix every available entropy source into the pool: the firmware boot seed
    /// (where supplied), the health-gated hardware RNG (where present), then the
    /// boot jitter scrape. Source mixing and degradation are specified in
    /// `core/kernel/docs/entropy.md` § Boot-time entropy.
    fn seed_pool_from_sources(boot_seed: &[u8])
    {
        use crate::arch::current::entropy as hw;

        let mut seeded = false;

        // Firmware-provided boot seed: pre-conditioned by its source (see
        // core/kernel/docs/entropy.md § Health tests), so absorb it directly
        // rather than through the raw-source health gate (which expects raw
        // samples and a 1024-byte startup run).
        if !boot_seed.is_empty()
        {
            pool::absorb(boot_seed);
            seeded = true;
            crate::kprintln!(
                "entropy: seeded from boot seed, {}",
                crate::klog::ByteSize(boot_seed.len() as u64)
            );
        }

        let hw_available = hw::hw_rng_available();
        if hw_available
        {
            let mut health = super::health::Health::new();
            let mut words = 0u32;
            // Bounded draw: startup needs 1024 bytes (128 words); the 512 cap
            // bounds the loop (each hw_rng_u64 retries internally), and a None
            // means the source gave up — stop and fall through to jitter.
            for _ in 0..512
            {
                let Some(w) = hw::hw_rng_u64()
                else
                {
                    break;
                };
                health.push_word(w);
                if health.failed()
                {
                    break;
                }
                pool::absorb(&w.to_le_bytes());
                words = words.saturating_add(1);
                if health.trusted()
                {
                    break;
                }
            }
            if health.trusted()
            {
                seeded = true;
                crate::kprintln!("entropy: seeded from hardware RNG, {words} words");
            }
            else if seeded
            {
                // The subsystem proceeds on the firmware boot seed absorbed
                // above, plus jitter (core/kernel/docs/entropy.md § Health tests).
                crate::kprintln!(warn: "entropy: hardware RNG not trusted, sources=boot-seed,jitter");
            }
            else
            {
                crate::kprintln!(warn: "entropy: hardware RNG not trusted, sources=jitter");
            }
        }

        if !seeded && !hw_available
        {
            crate::kprintln!(warn: "entropy: no seeded source, sources=jitter");
        }

        boot_jitter_scrape();
    }

    /// Absorb cycle-counter samples taken across intervening pool work. The
    /// microarchitectural timing of each absorb perturbs successive reads — a
    /// weak source, but distinct from the firmware seed and the hardware RNG.
    /// Where it is the only source, the result is the boot-entropy hole
    /// `core/kernel/docs/entropy.md` § Boot-time entropy describes. The 64-sample
    /// count is a tuning value for a supplementary source; it bounds no capacity.
    fn boot_jitter_scrape()
    {
        for _ in 0..64
        {
            let c = crate::arch::current::entropy::read_cycle_counter();
            pool::absorb(&c.to_le_bytes());
        }
    }

    /// What CPU `.0`'s generator reads of the machine: its jitter, the VMGENID
    /// GUID, the timer and the central pool.
    struct Machine(usize);

    impl Inputs for Machine
    {
        type Jitter = [u8; jitter::CONTRIBUTION_BYTES];

        fn guid(&self) -> Option<[u8; 16]>
        {
            vmgenid::read_guid()
        }

        fn now_us(&self) -> u64
        {
            crate::arch::current::timer::elapsed_us().unwrap_or(0)
        }

        fn jitter(&self) -> Option<Self::Jitter>
        {
            jitter::collect(self.0)
        }

        fn pool_seed(&self, mix: &[&[u8]], seed: &mut [u8])
        {
            pool::mix_and_draw_seed(mix, seed);
        }

        fn try_pool_seed(&self, mix: &[&[u8]], seed: &mut [u8]) -> bool
        {
            pool::try_mix_and_draw_seed(mix, seed)
        }
    }

    /// Borrow CPU `cpu`'s generator.
    ///
    /// # Safety
    /// `cpu` must be `< CPU_COUNT` and the caller must hold exclusive,
    /// non-reentrant access to this CPU's generator (interrupts disabled).
    unsafe fn cpu_rng(cpu: usize) -> &'static mut CpuRng
    {
        let base = CPURNG_PTR.load(Ordering::Acquire);
        debug_assert!(!base.is_null(), "entropy draw before init_storage");
        // SAFETY: caller contract: the slab is sized to CPU_COUNT and
        // cpu < CPU_COUNT, so the offset stays inside it.
        let slot = unsafe { base.add(cpu) };
        // SAFETY: caller contract: `slot` holds this CPU's initialised
        // generator, and the caller has exclusive access to it.
        unsafe { &mut *slot }
    }

    /// Run `f` on the calling CPU's generator, with its [`Machine`], with
    /// interrupts disabled from before the CPU is read to after `f` returns.
    ///
    /// The disable pins this CPU and bars every maskable interrupt, and with it
    /// any other draw on this CPU, for the whole call; the non-maskable entries
    /// draw nothing (`core/kernel/docs/entropy.md` § Draw API and consumers).
    /// So no two draws on one CPU overlap, and two never serve the same bytes.
    fn with_this_cpu_rng(f: impl FnOnce(&mut CpuRng, &Machine))
    {
        // SAFETY: kernel context; the matching restore is below.
        let saved = unsafe { crate::arch::current::cpu::save_and_disable_interrupts() };
        let cpu = crate::arch::current::cpu::current_cpu() as usize;
        // SAFETY: cpu < CPU_COUNT; interrupts are disabled until the restore
        // below, which gives this call exclusive access to the CPU's generator.
        f(unsafe { cpu_rng(cpu) }, &Machine(cpu));
        // SAFETY: `saved` came from the matching disable above.
        unsafe {
            crate::arch::current::cpu::restore_interrupts(saved);
        }
    }

    /// Fill `out` with fresh cryptographically-secure random bytes from the
    /// calling CPU's generator: each call its own squeeze and ratchet, so no
    /// byte of the output stays in the generator, and a due mandatory reseed
    /// waited for. The path for keys, seeds and long-lived layout
    /// (`SYS_GETRANDOM`, ASLR).
    ///
    /// Kernel-internal. MUST NOT be called from an interrupt handler or a
    /// non-maskable entry (it takes non-reentrant per-CPU generator state), nor
    /// before the pool is seeded (Phase 5).
    pub fn fill_bytes(out: &mut [u8])
    {
        debug_assert!(pool::is_seeded(), "entropy draw before pool seeded");
        with_this_cpu_rng(|rng, machine| rng.fill(machine, out));
    }

    /// Draw a uniformly-random `u32` from the calling CPU's buffered block.
    ///
    /// The small-draw path, for identifiers: the bytes come from a block squeezed
    /// ahead, whose undrawn bytes stay in memory until drawn or erased
    /// (`core/kernel/docs/entropy.md` § Scope and threat model). Never waits for
    /// the pool, which every CPU shares: a due mandatory reseed whose pool is
    /// held folds the CPU's jitter into its generator instead (§ Per-CPU CSPRNG
    /// and reseed policy). Shares [`fill_bytes`]'s contract.
    pub fn next_u32() -> u32
    {
        debug_assert!(pool::is_seeded(), "entropy draw before pool seeded");
        let mut b = [0u8; 4];
        with_this_cpu_rng(|rng, machine| rng.draw(machine, &mut b));
        u32::from_le_bytes(b)
    }

    /// Whether the pool has been seeded and the draw API is open.
    ///
    /// The pool is seeded in Phase 5, before any userspace process exists
    /// (Phase 9), so this is always true on the userspace draw path. The
    /// `SYS_GETRANDOM` handler checks it so the "draw before seeded" invariant
    /// (a debug-assert in [`fill_bytes`], compiled out in release) becomes an
    /// enforced error on the userspace entry point rather than an unchecked draw.
    pub fn is_seeded() -> bool
    {
        pool::is_seeded()
    }
}

#[cfg(not(test))]
pub use imp::{fill_bytes, init, init_ap, init_storage, is_seeded, next_u32};

/// Overwrite `bytes` with zeros through volatile stores, which the compiler
/// may not remove as dead, then fence the compiler. Clears secret material
/// from the kernel stack after its last use: a reseed's seed (`cpurng`) and
/// the stack copy of an `SYS_ENTROPY_CONTRIBUTE` contribution
/// (`syscall::entropy`), where a plain store before the buffer goes out of
/// scope is a dead store the optimiser may drop.
pub fn wipe(bytes: &mut [u8])
{
    for b in bytes.iter_mut()
    {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed `u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

#[cfg(test)]
mod tests
{
    use super::wipe;

    // Defect guarded: a wipe that misses a byte, leaving secret bytes on the
    // kernel stack. Whether the optimiser keeps the stores is a property of
    // the emitted code, which no host test observes.
    #[test]
    fn wipe_zeroes_every_byte()
    {
        let mut bytes = [0xA5u8; 256];
        wipe(&mut bytes);
        assert!(bytes.iter().all(|&b| b == 0));
    }
}
