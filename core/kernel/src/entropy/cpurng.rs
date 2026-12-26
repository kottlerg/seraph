// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/entropy/cpurng.rs

//! Per-CPU CSPRNG.
//!
//! One forward-secure generator per CPU, reseeded from the central pool and
//! touched only by its owning CPU (see the draw API in [`super`]); the reseed
//! decision is [`super::reseed_policy::decide`]. Small draws come from the
//! generator's buffered block ([`CpuRng::draw`]) and never wait for the pool,
//! the others from fresh output ([`CpuRng::fill`]), whose due reseed does.
//!
//! What a reseed reads of the machine comes through [`Inputs`], so the
//! generator and its two paths are host-tested against a pool that a test can
//! hold.
//!
//! Design: [entropy.md](../../docs/entropy.md) § Per-CPU CSPRNG and reseed
//! policy.

use super::reseed_policy::{self, Action};
use super::sponge::BufferedPrng;

/// Seed material drawn per reseed (256-bit reseed).
const RESEED_BYTES: usize = 32;

/// What a generator reads of its CPU and the machine to decide a reseed and to
/// run it.
pub trait Inputs
{
    /// One contribution of the CPU's jitter: its accumulator and the cycle
    /// counter now.
    type Jitter: AsRef<[u8]>;

    /// The live VMGENID GUID; `None` when the platform has none.
    fn guid(&self) -> Option<[u8; 16]>;

    /// Microseconds since boot; 0 while the timer is not calibrated.
    fn now_us(&self) -> u64;

    /// The CPU's jitter now; `None` before its accumulator exists.
    fn jitter(&self) -> Option<Self::Jitter>;

    /// Absorb `mix` into the pool, part by part, and draw `seed` from it, in
    /// one hold of the pool, waiting for it.
    fn pool_seed(&self, mix: &[&[u8]], seed: &mut [u8]);

    /// [`Self::pool_seed`] without waiting: `false`, with the pool and `seed`
    /// untouched, when the pool is held.
    fn try_pool_seed(&self, mix: &[&[u8]], seed: &mut [u8]) -> bool;
}

/// How far a generator's state descends from the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seeding
{
    /// The pool never seeded it: its output is predictable, and none may be
    /// served.
    Never,
    /// Seeded, and marked stale since: the next draw owes a mandatory reseed.
    Stale,
    /// Seeded, with only the draw interval, the time budget and the GUID to
    /// force the next reseed.
    Fresh,
}

/// What a reseed does when another CPU holds the pool.
#[derive(Clone, Copy)]
enum Pool
{
    /// Wait for it: a fresh fill's mandatory reseed.
    Wait,
    /// Leave it: every other reseed.
    Try,
}

/// A per-CPU generator plus its reseed bookkeeping.
pub struct CpuRng
{
    rng: BufferedPrng,
    draws_since_reseed: u64,
    seeding: Seeding,
    /// VMGENID GUID this generator last reseeded under; a live mismatch means
    /// the whole VM (this generator included) may be a replayed snapshot.
    /// Zero when the platform has no VMGENID. 16 bytes: the GUID is 128 bits.
    guid_seen: [u8; 16],
    /// `elapsed_us` timestamp of the last successful reseed (0 = none/uncalibrated).
    last_reseed_us: u64,
}

/// The per-CPU generator slab: one [`CpuRng`] per CPU.
#[cfg(not(test))]
pub(super) const CPURNG_SLAB: crate::sched::PerCpuSlab =
    crate::sched::PerCpuSlab::of::<CpuRng>("ENTROPY_CPURNG");
#[cfg(not(test))]
const _: () = assert!(
    CPURNG_SLAB.sized_at_every_width(),
    "ENTROPY_CPURNG slab overflows"
);

impl CpuRng
{
    /// An unseeded generator with an empty, zeroed block.
    pub const fn new() -> Self
    {
        Self {
            rng: BufferedPrng::new(),
            draws_since_reseed: 0,
            seeding: Seeding::Never,
            guid_seen: [0; 16],
            last_reseed_us: 0,
        }
    }

    /// Make a mandatory reseed due at the next draw, and erase the buffered
    /// block now. Used after the boot self-test capture, whose draw seeds the
    /// generator from the boot-time pool: the first consumer draw then reseeds
    /// with the runtime jitter accrued in between (see entropy.md § Boot-time
    /// entropy).
    pub fn mark_stale(&mut self)
    {
        if self.seeding == Seeding::Fresh
        {
            self.seeding = Seeding::Stale;
        }
        self.rng.erase();
    }

    /// Reseed from the pool: fold in the CPU's jitter, and `guid` (so
    /// post-resume output diverges across clones even under identical jitter),
    /// then draw and absorb fresh seed material. With [`Pool::Wait`] it waits
    /// for the pool and returns `true`; with [`Pool::Try`] it returns `false`
    /// when the pool is held, with the pool and the generator unchanged.
    fn reseed(
        &mut self,
        inputs: &impl Inputs,
        guid: Option<[u8; 16]>,
        now_us: u64,
        pool: Pool,
    ) -> bool
    {
        let jitter = inputs.jitter();
        let mix: [&[u8]; 2] = [
            jitter.as_ref().map_or(&[], AsRef::as_ref),
            guid.as_ref().map_or(&[], <[u8; 16]>::as_slice),
        ];
        let mut seed = [0u8; RESEED_BYTES];
        match pool
        {
            Pool::Wait => inputs.pool_seed(&mix, &mut seed),
            Pool::Try =>
            {
                if !inputs.try_pool_seed(&mix, &mut seed)
                {
                    return false;
                }
            }
        }
        self.rng.reseed(&seed);
        super::wipe(&mut seed);
        if let Some(g) = guid
        {
            self.guid_seen = g;
        }
        self.last_reseed_us = now_us;
        self.draws_since_reseed = 0;
        self.seeding = Seeding::Fresh;
        true
    }

    /// Stand in for a due reseed whose pool is held: erase the buffered block
    /// and fold the CPU's jitter and `guid` into the generator's own state. The
    /// bookkeeping stays, so the reseed is due again at the next draw of either
    /// path.
    fn fold_in(&mut self, inputs: &impl Inputs, guid: Option<[u8; 16]>)
    {
        self.rng.erase();
        if let Some(jitter) = inputs.jitter()
        {
            self.rng.reseed(jitter.as_ref());
        }
        if let Some(g) = guid
        {
            self.rng.reseed(&g);
        }
    }

    /// Fill `out` with fresh output, after any reseed the policy owes, for
    /// which it waits when it is mandatory.
    pub fn fill(&mut self, inputs: &impl Inputs, out: &mut [u8])
    {
        let (action, guid, now_us) = self.decide(inputs);
        match action
        {
            Action::Mandatory =>
            {
                self.reseed(inputs, guid, now_us, Pool::Wait);
            }
            Action::Opportunistic =>
            {
                self.reseed(inputs, None, now_us, Pool::Try);
            }
            Action::None =>
            {}
        }
        self.count_draw();
        self.rng.fill(out);
    }

    /// Fill `out` from the buffered block, after any reseed the policy owes,
    /// for which it never waits; a reseed, or the fold that stands in for a
    /// mandatory one, erases the block before any byte of it is served.
    ///
    /// # Panics
    /// When the pool never seeded this generator: a fold of jitter alone would
    /// serve predictable output. The boot self-test's [`Self::fill`] seeds every
    /// CPU's generator before a consumer draws from it (entropy.md § Boot
    /// wiring and lifecycle).
    pub fn draw(&mut self, inputs: &impl Inputs, out: &mut [u8])
    {
        assert!(
            self.seeding != Seeding::Never,
            "entropy: draw from a generator the pool never seeded"
        );
        let (action, guid, now_us) = self.decide(inputs);
        match action
        {
            Action::Mandatory =>
            {
                if !self.reseed(inputs, guid, now_us, Pool::Try)
                {
                    self.fold_in(inputs, guid);
                }
            }
            Action::Opportunistic =>
            {
                self.reseed(inputs, None, now_us, Pool::Try);
            }
            Action::None =>
            {}
        }
        self.count_draw();
        self.rng.draw(out);
    }

    /// This draw's reseed action, with the GUID and the time it was decided on.
    fn decide(&self, inputs: &impl Inputs) -> (Action, Option<[u8; 16]>, u64)
    {
        let guid = inputs.guid();
        let guid_changed = matches!(guid, Some(g) if g != self.guid_seen);
        let now_us = inputs.now_us();
        let action = reseed_policy::decide(
            self.seeding == Seeding::Fresh,
            guid_changed,
            self.draws_since_reseed,
            now_us,
            self.last_reseed_us,
        );
        (action, guid, now_us)
    }

    fn count_draw(&mut self)
    {
        self.draws_since_reseed = self.draws_since_reseed.saturating_add(1);
    }
}

#[cfg(test)]
mod tests
{
    use core::cell::{Cell, RefCell};

    use super::super::reseed_policy::{RESEED_OVERDUE_FACTOR, RESEED_TIME_BUDGET_US};
    use super::super::sponge::Prng;
    use super::*;

    const OVERDUE_US: u64 = RESEED_TIME_BUDGET_US * RESEED_OVERDUE_FACTOR;

    /// A machine with a pool a test holds and lets go. A wait for a held pool
    /// ends by the holder's release, and is counted.
    struct Machine
    {
        pool: RefCell<Prng>,
        held: Cell<bool>,
        waits: Cell<u32>,
        seeds: Cell<u32>,
        jitter: Cell<u8>,
        guid: Cell<Option<[u8; 16]>>,
        now_us: Cell<u64>,
    }

    impl Machine
    {
        fn new() -> Self
        {
            let mut pool = Prng::new();
            pool.absorb(b"boot seed");
            Self {
                pool: RefCell::new(pool),
                held: Cell::new(false),
                waits: Cell::new(0),
                seeds: Cell::new(0),
                jitter: Cell::new(1),
                guid: Cell::new(Some([7; 16])),
                now_us: Cell::new(1),
            }
        }

        /// The machine and its CPU's generator as the first consumer draw finds
        /// them: seeded by the self-test's fill, then marked stale.
        fn booted() -> (Self, CpuRng)
        {
            let machine = Self::new();
            let mut rng = CpuRng::new();
            rng.fill(&machine, &mut [0; 32]);
            rng.mark_stale();
            machine.seeds.set(0);
            (machine, rng)
        }
    }

    impl Inputs for Machine
    {
        type Jitter = [u8; 8];

        fn guid(&self) -> Option<[u8; 16]>
        {
            self.guid.get()
        }

        fn now_us(&self) -> u64
        {
            self.now_us.get()
        }

        fn jitter(&self) -> Option<[u8; 8]>
        {
            Some([self.jitter.get(); 8])
        }

        fn pool_seed(&self, mix: &[&[u8]], seed: &mut [u8])
        {
            if self.held.replace(false)
            {
                self.waits.set(self.waits.get() + 1);
            }
            assert!(self.try_pool_seed(mix, seed));
        }

        fn try_pool_seed(&self, mix: &[&[u8]], seed: &mut [u8]) -> bool
        {
            if self.held.get()
            {
                return false;
            }
            let mut pool = self.pool.borrow_mut();
            for part in mix
            {
                pool.absorb(part);
            }
            pool.fill(seed);
            self.seeds.set(self.seeds.get() + 1);
            true
        }
    }

    fn draw(machine: &Machine, rng: &mut CpuRng) -> [u8; 16]
    {
        let mut out = [0; 16];
        rng.draw(machine, &mut out);
        out
    }

    // Defect guarded: a small draw that waits for the pool, which queues every
    // CPU that creates or deletes a thread behind one lock.
    #[test]
    fn a_draw_with_a_reseed_due_never_waits_for_a_held_pool()
    {
        let (machine, mut rng) = Machine::booted();
        machine.held.set(true);
        let first = draw(&machine, &mut rng);
        assert_ne!(first, draw(&machine, &mut rng));
        assert_eq!((machine.waits.get(), machine.seeds.get()), (0, 0));
    }

    // Defect guarded: a fold that leaves out one of its inputs, so two clones
    // of a snapshot emit one stream while the pool is held.
    #[test]
    fn a_draw_beside_a_held_pool_depends_on_the_jitter_and_on_the_guid()
    {
        let output = |jitter: u8, guid: [u8; 16]| {
            let (machine, mut rng) = Machine::booted();
            machine.held.set(true);
            machine.jitter.set(jitter);
            machine.guid.set(Some(guid));
            draw(&machine, &mut rng)
        };
        let base = output(1, [7; 16]);
        assert_eq!(base, output(1, [7; 16]));
        assert_ne!(base, output(2, [7; 16]));
        assert_ne!(base, output(1, [8; 16]));
    }

    // Defect guarded: bytes squeezed before a snapshot, still in the block,
    // served after the GUID changed because the pool was held.
    #[test]
    fn a_draw_beside_a_held_pool_serves_none_of_the_old_block()
    {
        let next = |guid: [u8; 16]| {
            let (machine, mut rng) = Machine::booted();
            draw(&machine, &mut rng);
            machine.held.set(true);
            machine.guid.set(Some(guid));
            draw(&machine, &mut rng)
        };
        assert_ne!(next([7; 16]), next([8; 16]));
    }

    // Defect guarded: a fold recorded as a reseed, which would leave the
    // generator without the pool's share for another whole interval.
    #[test]
    fn a_mandatory_reseed_stays_due_until_the_pool_gives_its_seed()
    {
        for due in [
            |_: &Machine, rng: &mut CpuRng| rng.mark_stale(),
            |m: &Machine, _: &mut CpuRng| m.guid.set(Some([9; 16])),
            |m: &Machine, _: &mut CpuRng| m.now_us.set(1 + OVERDUE_US),
        ]
        {
            let (machine, mut rng) = Machine::booted();
            draw(&machine, &mut rng);
            assert_eq!(machine.seeds.get(), 1);
            due(&machine, &mut rng);
            machine.held.set(true);
            draw(&machine, &mut rng);
            draw(&machine, &mut rng);
            assert_eq!(machine.seeds.get(), 1);
            machine.held.set(false);
            draw(&machine, &mut rng);
            assert_eq!(machine.seeds.get(), 2);
            draw(&machine, &mut rng);
            assert_eq!(machine.seeds.get(), 2);
        }
    }

    // Defect guarded: a secret served from a generator whose mandatory reseed
    // was skipped, by a fill beside a held pool or after a draw's fold.
    #[test]
    fn a_fill_waits_for_a_mandatory_reseed()
    {
        let (machine, mut rng) = Machine::booted();
        machine.held.set(true);
        draw(&machine, &mut rng);
        rng.fill(&machine, &mut [0; 32]);
        assert_eq!((machine.waits.get(), machine.seeds.get()), (1, 1));
    }

    // Defect guarded: either path waiting for an opportunistic reseed.
    #[test]
    fn neither_path_waits_for_an_opportunistic_reseed()
    {
        let (machine, mut rng) = Machine::booted();
        draw(&machine, &mut rng);
        machine.now_us.set(1 + RESEED_TIME_BUDGET_US);
        machine.held.set(true);
        rng.fill(&machine, &mut [0; 32]);
        draw(&machine, &mut rng);
        assert_eq!((machine.waits.get(), machine.seeds.get()), (0, 1));
    }

    // Defect guarded: predictable identifiers from a generator the pool never
    // seeded, which marking stale must not hide.
    #[test]
    #[should_panic(expected = "never seeded")]
    fn a_draw_from_a_never_seeded_generator_halts()
    {
        let mut rng = CpuRng::new();
        rng.mark_stale();
        draw(&Machine::new(), &mut rng);
    }
}
