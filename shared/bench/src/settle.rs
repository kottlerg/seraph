// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/bench/src/settle.rs

//! Settling a CPU before a measured loop: sleeping until a sleep in which the
//! CPU halted, so that no thread an earlier step woke still waits to run there
//! as the loop opens (`shared/bench/README.md` § Settling).

use core::fmt;

/// The sleeps [`settle`] takes, none of which saw the CPU halt, before it
/// gives up: 100 ms of sleeps, against the less than 0.1 ms in which logd's
/// sink writer writes a result line under icount.
pub const SETTLE_SLEEPS: u32 = 100;

/// The length of each of [`settle`]'s sleeps, in milliseconds.
pub const SETTLE_SLEEP_MS: u64 = 1;

/// Why [`settle`] did not settle the CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsettled<E>
{
    /// The idle-halt read after a sleep failed, with its error.
    Read(E),
    /// [`SETTLE_SLEEPS`] sleeps passed, and none saw the CPU halt.
    Busy,
}

impl<E: fmt::Display> fmt::Display for Unsettled<E>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::Read(e) => write!(f, "idle-halt read: error {e}"),
            Self::Busy => write!(
                f,
                "the CPU did not halt in {SETTLE_SLEEPS} sleeps of {SETTLE_SLEEP_MS} ms"
            ),
        }
    }
}

/// Settle the calling thread's CPU: `sleep` until a sleep in which the CPU
/// halted, which it does only once no thread waits to run there. Every thread
/// an earlier step woke has then run until it blocked.
///
/// The halt came before the tick that ended the sleep, so a thread that tick
/// woke too, or one that thread woke, can still wait as this returns: a loop
/// is free of waiting threads only when no periodic sleeper, and no work a
/// device's completion resumes, runs beside it on the CPU, which is the
/// caller's to see to.
///
/// `idle_halts` is the calling thread's `SYS_SYSTEM_INFO(IdleHalts)` call
/// (`syscall::idle_halts`), the thread pinned to the CPU: each call returns
/// the CPU's halts since the thread's previous call and marks the count
/// (`shared/bench/README.md` § Idle halts). The call before each sleep is the
/// mark, whose value is not read, since a call with no mark before it fails;
/// the call after the sleep reads the halts in it. `sleep` blocks the thread
/// for [`SETTLE_SLEEP_MS`].
///
/// # Errors
/// [`Unsettled::Read`] when a read after a sleep fails, and
/// [`Unsettled::Busy`] after [`SETTLE_SLEEPS`] sleeps none of which saw a
/// halt: a loop opened then would open with a thread waiting.
pub fn settle<E>(
    mut idle_halts: impl FnMut() -> Result<u64, E>,
    mut sleep: impl FnMut(),
) -> Result<(), Unsettled<E>>
{
    for _ in 0..SETTLE_SLEEPS
    {
        // The mark: its value holds the halts before this sleep.
        let _ = idle_halts();
        sleep();
        if idle_halts().map_err(Unsettled::Read)? > 0
        {
            return Ok(());
        }
    }
    Err(Unsettled::Busy)
}

#[cfg(test)]
mod tests
{
    use core::cell::{Cell, RefCell};
    use std::collections::VecDeque;

    use super::{SETTLE_SLEEPS, Unsettled, settle};

    /// A CPU's idle-halt count as one thread's calls see it: `halts` holds
    /// the halts since the thread's last call, `marked` whether it made one,
    /// and each sleep adds the next of `per_sleep` (none once it runs out).
    struct Cpu
    {
        halts: Cell<u64>,
        marked: Cell<bool>,
        per_sleep: RefCell<VecDeque<u64>>,
        sleeps: Cell<u32>,
        failing_read: Option<u32>,
    }

    impl Cpu
    {
        fn new(before: u64, per_sleep: &[u64]) -> Self
        {
            Self {
                halts: Cell::new(before),
                marked: Cell::new(false),
                per_sleep: RefCell::new(per_sleep.iter().copied().collect()),
                sleeps: Cell::new(0),
                failing_read: None,
            }
        }

        /// A call fails with no mark before it, and after the sleep
        /// `failing_read` names.
        fn idle_halts(&self) -> Result<u64, i64>
        {
            let fails = !self.marked.get() || self.failing_read == Some(self.sleeps.get());
            self.marked.set(true);
            let halts = self.halts.replace(0);
            if fails { Err(-1) } else { Ok(halts) }
        }

        fn sleep(&self)
        {
            self.sleeps.set(self.sleeps.get() + 1);
            let added = self.per_sleep.borrow_mut().pop_front().unwrap_or(0);
            self.halts.set(self.halts.get() + added);
        }

        fn settle(&self) -> Result<(), Unsettled<i64>>
        {
            settle(|| self.idle_halts(), || self.sleep())
        }
    }

    #[test]
    fn a_halt_in_the_first_sleep_settles_after_it()
    {
        let cpu = Cpu::new(0, &[1]);
        assert_eq!(cpu.settle(), Ok(()));
        assert_eq!(cpu.sleeps.get(), 1);
    }

    #[test]
    fn sleeps_continue_until_one_sees_a_halt()
    {
        let cpu = Cpu::new(0, &[0, 0, 3]);
        assert_eq!(cpu.settle(), Ok(()));
        assert_eq!(cpu.sleeps.get(), 3);
    }

    #[test]
    fn halts_before_the_first_mark_do_not_settle()
    {
        let cpu = Cpu::new(5, &[0, 1]);
        assert_eq!(cpu.settle(), Ok(()));
        assert_eq!(cpu.sleeps.get(), 2);
    }

    #[test]
    fn no_halt_in_the_bound_is_busy()
    {
        let cpu = Cpu::new(0, &[]);
        assert_eq!(cpu.settle(), Err(Unsettled::Busy));
        assert_eq!(cpu.sleeps.get(), SETTLE_SLEEPS);
    }

    #[test]
    fn a_halt_past_the_bound_is_not_seen()
    {
        let mut late = vec![0; SETTLE_SLEEPS as usize];
        late.push(1);
        let cpu = Cpu::new(0, &late);
        assert_eq!(cpu.settle(), Err(Unsettled::Busy));
        assert_eq!(cpu.sleeps.get(), SETTLE_SLEEPS);
    }

    #[test]
    fn a_failed_read_after_a_sleep_is_reported()
    {
        let mut cpu = Cpu::new(0, &[0, 1]);
        cpu.failing_read = Some(1);
        assert_eq!(cpu.settle(), Err(Unsettled::Read(-1)));
        assert_eq!(cpu.sleeps.get(), 1);
    }

    #[test]
    fn the_errors_name_their_cause()
    {
        assert_eq!(Unsettled::Read(-3).to_string(), "idle-halt read: error -3");
        assert_eq!(
            Unsettled::<i64>::Busy.to_string(),
            "the CPU did not halt in 100 sleeps of 1 ms"
        );
    }
}
