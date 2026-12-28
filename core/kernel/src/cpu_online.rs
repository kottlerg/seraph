// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cpu_online.rs

//! The CPUs that are online: that run the kernel and answer an interrupt.
//!
//! The boot CPU is online from Phase 4. An application processor adds itself
//! at the end of its start ([`enter`]) and leaves at the end of a stop
//! ([`leave`]; `cpu_stop`), each on its own CPU, so the set never names a CPU
//! that cannot answer.
//!
//! Placement asks the set at every wake, and nearly always no CPU is missing
//! from it. So the module also counts the CPUs of the boot that are missing, and
//! [`is_online`] reads the set only while there are some.
//!
//! # The set and a TLB shootdown
//!
//! A shootdown must neither wait for a stopped CPU nor miss one that starts
//! (core/kernel/docs/memory-internals.md § SMP TLB Shootdown). Each side makes
//! its own write, then a full fence, then reads the other's:
//!
//! | Side | Writes | Then |
//! |---|---|---|
//! | Initiator | the page-table entry, then its request with the target's bit | [`release_offline`]: takes the bits of CPUs not in the set out of the request |
//! | Stopping CPU | its bit out of the set ([`leave`]) | flushes its TLB for and answers every request that names it, then halts |
//! | Starting CPU | its bit into the set ([`enter`]) | flushes its whole TLB, then answers |
//!
//! So of an initiator and a stopping CPU at least one sees the other: the
//! initiator takes the bit out, or the CPU answers the request. Of an initiator
//! and a starting CPU likewise: the initiator waits for the CPU, or the CPU's
//! flush follows the entry's write. Both may clear one request's bit, and
//! the second clear changes nothing. A stopping CPU's clear cannot reach a later
//! request that names it in earnest, since the CPU is online again only after
//! it halted.

use core::sync::atomic::{AtomicU32, Ordering, fence};

use crate::cpu_mask::AtomicCpuMask;

/// Take `cpu` out of `online`, counted in `offline` first, so that a CPU which sees
/// a count of 0 is one that did not yet see the CPU leave. A full fence follows, so the caller's next reads of
/// the shootdown requests see every request whose initiator did not see the
/// CPU leave.
fn leave_set(online: &AtomicCpuMask, offline: &AtomicU32, cpu: usize)
{
    offline.fetch_add(1, Ordering::Relaxed);
    online.clear_cpu(cpu, Ordering::Release);
    fence(Ordering::SeqCst);
}

/// Add `cpu` to `online`, then take it off the count `offline`: Release, so a CPU
/// that sees the count reach 0 sees what every CPU that entered wrote before. A
/// full fence follows, so the TLB flush the caller makes
/// next sees every page-table entry whose shootdown did not see the CPU enter.
fn enter_set(online: &AtomicCpuMask, offline: &AtomicU32, cpu: usize)
{
    online.set_cpu(cpu, Ordering::Release);
    offline.fetch_sub(1, Ordering::Release);
    fence(Ordering::SeqCst);
}

/// Take every CPU not in `online` out of `pending`, a request just published. A
/// full fence comes first, so a CPU this finds in the set reads the request
/// after it leaves.
fn release_offline_from(online: &AtomicCpuMask, pending: &AtomicCpuMask)
{
    fence(Ordering::SeqCst);
    pending.retain(online);
}

#[cfg(not(test))]
pub use live::{enter, init_storage, is_online, leave, release_offline};

#[cfg(test)]
pub use host::is_online;

/// The set a host test sees: every CPU, but for those the test took out.
#[cfg(test)]
pub mod host
{
    use std::cell::RefCell;
    use std::collections::HashSet;

    std::thread_local! {
        static STOPPED: RefCell<HashSet<usize>> = RefCell::default();
    }

    /// Whether `cpu` is online in the running test.
    pub fn is_online(cpu: usize) -> bool
    {
        STOPPED.with_borrow(|stopped| !stopped.contains(&cpu))
    }

    /// Take `cpus` out of the set for the rest of the running test.
    pub fn stop(cpus: &[usize])
    {
        STOPPED.with_borrow_mut(|stopped| stopped.extend(cpus));
    }
}

#[cfg(not(test))]
mod live
{
    use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicU64, Ordering};

    use super::{enter_set, leave_set, release_offline_from};
    use crate::cpu_mask::{AtomicCpuMask, mask_words};

    /// The set's words, `mask_words()` of them; null until [`init_storage`].
    static ONLINE_WORDS: AtomicPtr<AtomicU64> = AtomicPtr::new(core::ptr::null_mut());

    /// The CPUs below `CPU_COUNT` that are not in the set. Not 0 before
    /// [`init_storage`], when no CPU is.
    static OFFLINE: AtomicU32 = AtomicU32::new(u32::MAX);

    /// Allocate the set, holding the boot CPU alone. Called once from
    /// `percpu::init_storage` (Phase 4), after the CPU count and the mask
    /// width are set and before any AP starts.
    pub fn init_storage(allocator: &mut crate::mm::BuddyAllocator)
    {
        // At most `MAX_MASK_WORDS` words, so the byte count does not wrap.
        let bytes = mask_words().wrapping_mul(core::mem::size_of::<AtomicU64>());
        let words = crate::sched::alloc_zeroed_slab::<AtomicU64>(bytes, allocator, "CPU_ONLINE");
        ONLINE_WORDS.store(words, Ordering::Release);
        OFFLINE.store(
            crate::sched::CPU_COUNT.load(Ordering::Relaxed),
            Ordering::Relaxed,
        );
        enter(0);
    }

    /// The set; one with no words before [`init_storage`].
    fn online() -> AtomicCpuMask
    {
        let words = ONLINE_WORDS.load(Ordering::Acquire);
        if words.is_null()
        {
            return AtomicCpuMask::unattached();
        }
        // SAFETY: init_storage published `mask_words()` zeroed words, never
        // freed, which only this module reaches, through views.
        unsafe { AtomicCpuMask::over(words, mask_words()) }
    }

    /// Whether `cpu`, below `CPU_COUNT`, is online. Acquire: what a CPU wrote
    /// before it entered is visible to one that sees it here.
    #[inline]
    pub fn is_online(cpu: usize) -> bool
    {
        OFFLINE.load(Ordering::Acquire) == 0 || in_set(cpu)
    }

    /// [`is_online`] while a CPU is missing from the set.
    #[cold]
    #[inline(never)]
    fn in_set(cpu: usize) -> bool
    {
        online().test_cpu(cpu, Ordering::Acquire)
    }

    /// Put this CPU, `cpu`, online: the end of its start, right before it flushes
    /// its whole TLB (module documentation).
    pub fn enter(cpu: usize)
    {
        enter_set(&online(), &OFFLINE, cpu);
    }

    /// Take this CPU, `cpu`, offline: right before it serves the shootdown
    /// requests that name it for the last time and halts (module documentation).
    pub fn leave(cpu: usize)
    {
        leave_set(&online(), &OFFLINE, cpu);
    }

    /// Take every CPU that is not online out of `pending`, the request this CPU
    /// just published (module documentation).
    pub fn release_offline(pending: &AtomicCpuMask)
    {
        release_offline_from(&online(), pending);
    }
}

#[cfg(test)]
mod tests
{
    use std::collections::HashSet;

    use super::*;

    /// An order of the two sides' steps: the module's, or one that breaks it.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Rule
    {
        /// The module's order.
        Module,
        /// The stopping CPU looks for requests, then leaves the set.
        LooksBeforeLeaving,
        /// The stopping CPU does not fence between leaving and looking.
        LeavesUnfenced,
        /// The starting CPU flushes, then enters the set.
        FlushesBeforeEntering,
        /// The starting CPU does not fence between entering and flushing.
        EntersUnfenced,
        /// The initiator reads the set, then publishes its request.
        ReadsBeforeRequesting,
        /// The initiator does not fence between its request and the read.
        RequestsUnfenced,
    }

    /// One CPU that stops and starts, one step per transition.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
    enum Cpu
    {
        Running,
        Leave,
        LeaveFence,
        Look,
        Answer,
        Halted,
        Enter,
        EnterFence,
        Flush,
        RunningAgain,
    }

    /// One initiator, which shoots one page down twice, one step per transition.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    enum Initiator
    {
        Unmap,
        Request,
        Fence,
        ReadSet,
        Release,
        Wait,
        Complete,
    }

    /// Both sides and the memory they share. A write enters its CPU's store
    /// buffer (`late_*`) and reaches memory at any later transition, or at that
    /// CPU's fence or atomic read-modify-write at the latest.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    #[expect(
        clippy::struct_excessive_bools,
        reason = "each bool is one memory cell or store-buffer slot of the model, and every \
                  combination of them is a state"
    )]
    struct World
    {
        cpu: Cpu,
        initiator: Initiator,
        rounds_left: u8,
        /// The page-table entry maps the page.
        mapped: bool,
        /// The request names the CPU.
        pending: bool,
        /// The set holds the CPU.
        online: bool,
        late_unmap: bool,
        late_request: bool,
        late_online: Option<bool>,
        /// The CPU's TLB holds the page's translation.
        cached: bool,
    }

    /// How an order fails.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Failure
    {
        /// The initiator waits for a halted CPU.
        Hang,
        /// The CPU runs with a translation whose shootdown completed.
        Stale,
    }

    impl World
    {
        const START: Self = Self {
            cpu: Cpu::Running,
            initiator: Initiator::Unmap,
            rounds_left: 1,
            mapped: true,
            pending: false,
            online: true,
            late_unmap: false,
            late_request: false,
            late_online: None,
            cached: false,
        };

        fn initiator_drained(&self) -> bool
        {
            !self.late_unmap && !self.late_request
        }

        /// The buffered writes that may reach memory next, each side's in order.
        fn drains(self) -> Vec<Self>
        {
            let mut next = Vec::new();
            if self.late_unmap
            {
                next.push(Self {
                    mapped: false,
                    late_unmap: false,
                    ..self
                });
            }
            else if self.late_request
            {
                next.push(Self {
                    pending: true,
                    late_request: false,
                    ..self
                });
            }
            if let Some(online) = self.late_online
            {
                next.push(Self {
                    online,
                    late_online: None,
                    ..self
                });
            }
            next
        }

        /// The initiator's next step, when it can take one.
        fn initiator_step(self, rule: Rule) -> Option<Self>
        {
            let read_first = rule == Rule::ReadsBeforeRequesting;
            let to = |initiator| Self { initiator, ..self };
            match self.initiator
            {
                Initiator::Unmap => Some(Self {
                    late_unmap: true,
                    ..to(
                        if read_first
                        {
                            Initiator::ReadSet
                        }
                        else
                        {
                            Initiator::Request
                        },
                    )
                }),
                Initiator::Request => Some(Self {
                    late_request: true,
                    ..to(
                        if read_first
                        {
                            Initiator::Wait
                        }
                        else
                        {
                            Initiator::Fence
                        },
                    )
                }),
                Initiator::Fence => (rule == Rule::RequestsUnfenced || self.initiator_drained())
                    .then(|| to(Initiator::ReadSet)),
                Initiator::ReadSet if read_first => Some(to(Initiator::Request)),
                Initiator::ReadSet if self.online => Some(to(Initiator::Wait)),
                Initiator::ReadSet => Some(to(Initiator::Release)),
                Initiator::Release => self.initiator_drained().then(|| Self {
                    pending: false,
                    ..to(Initiator::Wait)
                }),
                Initiator::Wait =>
                {
                    (self.initiator_drained() && !self.pending).then(|| to(Initiator::Complete))
                }
                Initiator::Complete => self.rounds_left.checked_sub(1).map(|rounds_left| Self {
                    rounds_left,
                    mapped: true,
                    ..to(Initiator::Unmap)
                }),
            }
        }

        /// The CPU's possible next steps: its program's, a page walk that caches
        /// the page, and, while it answers interrupts, the request's service.
        fn cpu_steps(self, rule: Rule) -> Vec<Self>
        {
            let to = |cpu| Self { cpu, ..self };
            let drained = self.late_online.is_none();
            let look_first = rule == Rule::LooksBeforeLeaving;
            let flush_first = rule == Rule::FlushesBeforeEntering;
            let mut next = Vec::new();
            if self.cpu != Cpu::Halted && self.mapped
            {
                next.push(Self {
                    cached: true,
                    ..self
                });
            }
            if matches!(self.cpu, Cpu::Running | Cpu::RunningAgain) && self.pending
            {
                next.push(Self {
                    cached: false,
                    pending: false,
                    ..self
                });
            }
            match self.cpu
            {
                Cpu::Running => next.push(to(if look_first { Cpu::Look } else { Cpu::Leave })),
                Cpu::Leave => next.push(Self {
                    late_online: Some(false),
                    ..to(
                        if look_first
                        {
                            Cpu::Halted
                        }
                        else
                        {
                            Cpu::LeaveFence
                        },
                    )
                }),
                Cpu::LeaveFence if rule == Rule::LeavesUnfenced || drained =>
                {
                    next.push(to(Cpu::Look));
                }
                Cpu::Look if self.pending => next.push(to(Cpu::Answer)),
                Cpu::Look => next.push(to(if look_first { Cpu::Leave } else { Cpu::Halted })),
                Cpu::Answer => next.push(Self {
                    cached: false,
                    pending: false,
                    ..to(if look_first { Cpu::Leave } else { Cpu::Halted })
                }),
                Cpu::Halted if drained =>
                {
                    next.push(to(if flush_first { Cpu::Flush } else { Cpu::Enter }));
                }
                Cpu::Enter => next.push(Self {
                    late_online: Some(true),
                    ..to(
                        if flush_first
                        {
                            Cpu::RunningAgain
                        }
                        else
                        {
                            Cpu::EnterFence
                        },
                    )
                }),
                Cpu::EnterFence if rule == Rule::EntersUnfenced || drained =>
                {
                    next.push(to(Cpu::Flush));
                }
                Cpu::Flush => next.push(Self {
                    cached: false,
                    ..to(
                        if flush_first
                        {
                            Cpu::Enter
                        }
                        else
                        {
                            Cpu::RunningAgain
                        },
                    )
                }),
                Cpu::LeaveFence | Cpu::EnterFence | Cpu::Halted | Cpu::RunningAgain =>
                {}
            }
            next
        }

        /// What is wrong in this state. A CPU that has left the set and not yet
        /// flushed at its start uses no translation a shootdown ends.
        fn failure(self, rule: Rule) -> Option<Failure>
        {
            let uses_tlb = matches!(self.cpu, Cpu::Running | Cpu::Leave | Cpu::RunningAgain);
            if self.initiator == Initiator::Complete && self.cached && uses_tlb
            {
                return Some(Failure::Stale);
            }
            let stuck = self.initiator != Initiator::Complete
                && self.cpu == Cpu::Halted
                && self.drains().is_empty()
                && self.initiator_step(rule).is_none();
            stuck.then_some(Failure::Hang)
        }
    }

    /// Every failure `rule` reaches over all interleavings, and the number of
    /// states seen.
    fn explore(rule: Rule) -> (Vec<Failure>, usize)
    {
        let mut seen = HashSet::from([World::START]);
        let mut todo = vec![World::START];
        let mut failures = Vec::new();
        while let Some(world) = todo.pop()
        {
            if let Some(failure) = world.failure(rule)
            {
                if !failures.contains(&failure)
                {
                    failures.push(failure);
                }
                continue;
            }
            let steps = world
                .drains()
                .into_iter()
                .chain(world.initiator_step(rule))
                .chain(world.cpu_steps(rule));
            for next in steps
            {
                if seen.insert(next)
                {
                    todo.push(next);
                }
            }
        }
        (failures, seen.len())
    }

    // Defect caught: an order in which a shootdown waits for a CPU that
    // halted, or a CPU starts with a translation whose shootdown completed.
    #[test]
    fn no_interleaving_hangs_a_shootdown_or_keeps_a_stale_translation()
    {
        let (failures, states) = explore(Rule::Module);
        assert_eq!(failures, []);
        assert!(states > 100, "the model explored only {states} states");
    }

    // Defect caught: a model too weak to see a broken order, which would pass
    // the module's order whatever it is.
    #[test]
    fn the_model_finds_the_failure_of_each_broken_order()
    {
        for (rule, failure) in [
            (Rule::LooksBeforeLeaving, Failure::Hang),
            (Rule::LeavesUnfenced, Failure::Hang),
            (Rule::FlushesBeforeEntering, Failure::Stale),
            (Rule::EntersUnfenced, Failure::Stale),
            (Rule::ReadsBeforeRequesting, Failure::Hang),
            (Rule::RequestsUnfenced, Failure::Hang),
        ]
        {
            assert!(
                explore(rule).0.contains(&failure),
                "{rule:?}: no {failure:?}"
            );
        }
    }

    // Defect caught: an operation that acts on another CPU's bit; a release
    // that drops an online target or keeps an offline one; or a count of the
    // CPUs missing that is 0 while one is, which hides it from `is_online`.
    #[test]
    fn a_request_keeps_exactly_its_online_targets()
    {
        let mask = || {
            let words: &'static mut [core::sync::atomic::AtomicU64] =
                Vec::from_iter((0..2).map(|_| core::sync::atomic::AtomicU64::new(0))).leak();
            // SAFETY: leaked storage, reserved for this mask.
            unsafe { AtomicCpuMask::attach(words.as_mut_ptr(), words.len()) }
        };
        let (online, pending) = (mask(), mask());
        let offline = AtomicU32::new(4);
        for cpu in [0, 1, 64, 70]
        {
            enter_set(&online, &offline, cpu);
            pending.set_cpu(cpu, Ordering::Relaxed);
        }
        assert_eq!(offline.load(Ordering::Relaxed), 0, "every CPU of the boot");
        pending.set_cpu(100, Ordering::Relaxed);
        leave_set(&online, &offline, 64);
        assert_eq!(offline.load(Ordering::Relaxed), 1);
        release_offline_from(&online, &pending);
        assert_eq!(
            pending.iter(Ordering::Relaxed).collect::<Vec<_>>(),
            [0, 1, 70]
        );
    }
}
