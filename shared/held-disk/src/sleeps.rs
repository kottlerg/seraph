// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/held-disk/src/sleeps.rs

//! A client's questions to devmgr, one for all of its threads ([`Sleeps`]), and
//! the wait of one request that no other thread waits behind ([`Wait`]).

use std::cell::Cell;
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ipc::devmgr_labels::DevicePhase;

use crate::{Asking, Next, POLL, Phase, Turn, Waiter, expired, held_off};

/// Ask devmgr on the SEND given, which carries `PHASE_QUERY`: its answer, `None`
/// when there was none within [`crate::ANSWER_TIMEOUT_MS`] or it was a refusal.
pub type Ask = fn(u64) -> Option<DevicePhase>;

/// What the threads of one client know of the device phases of system sleeps.
#[derive(Debug)]
pub struct Sleeps
{
    /// The SEND on devmgr's registry that carries `PHASE_QUERY`.
    phase_query: u64,
    ask: Ask,
    /// The start of the clock the rule counts on.
    base: Instant,
    asking: Mutex<Asking>,
    /// Signalled at each answer.
    answered: Condvar,
}

impl Sleeps
{
    /// Those of a client that asks through `ask` on `phase_query`, its clock
    /// counted from `base`.
    #[must_use]
    pub fn with(phase_query: u64, ask: Ask, base: Instant) -> Self
    {
        Self {
            phase_query,
            ask,
            base,
            asking: Mutex::new(Asking::new()),
            answered: Condvar::new(),
        }
    }

    /// Those of a client whose SEND with `PHASE_QUERY` is `phase_query`. A client
    /// without one passes 0: each question then fails at once, and its servers are
    /// given up at their bounds.
    #[cfg(target_os = "seraph")]
    #[must_use]
    pub fn new(phase_query: u64) -> Self
    {
        Self::counted_from(phase_query, Instant::now())
    }

    /// As [`Sleeps::new`], on the clock of a client that counts from `base`.
    #[cfg(target_os = "seraph")]
    #[must_use]
    pub fn counted_from(phase_query: u64, base: Instant) -> Self
    {
        Self::with(phase_query, ask_devmgr, base)
    }

    /// The time on the rule's clock.
    #[must_use]
    pub fn now(&self) -> Duration
    {
        self.base.elapsed()
    }

    /// The latest end of a phase that devmgr stated to any thread.
    #[must_use]
    pub fn ended(&self) -> Option<Duration>
    {
        self.asking
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .ended()
    }

    /// Whether a phase is known to be open now, without a question: one of the
    /// client's threads waits it out ([`Asking::is_open`]).
    #[must_use]
    pub fn is_open(&self) -> bool
    {
        let now = self.now();
        self.asking
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_open(now)
    }

    /// What devmgr answers to a question asked at `since` or later: another
    /// thread's when there is one, else this one's. A devmgr that does not answer
    /// is one that knows of no phase, so a server is then given up at its bound.
    pub fn phase(&self, since: Duration) -> Phase
    {
        let mut asking = self.asking.lock().unwrap_or_else(PoisonError::into_inner);
        loop
        {
            match asking.turn(since)
            {
                Turn::Known(phase) => return phase,
                Turn::Wait =>
                {
                    asking = self
                        .answered
                        .wait(asking)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                Turn::Ask =>
                {
                    drop(asking);
                    let asked = self.now();
                    let answer = (self.ask)(self.phase_query);
                    let phase = Phase::stated(answer, self.now());
                    self.asking
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .answered(asked, phase);
                    self.answered.notify_all();
                    return phase;
                }
            }
        }
    }
}

/// A thread that no request waits behind, so it may wait every phase out.
impl Waiter for Sleeps
{
    fn now(&self) -> Duration
    {
        Self::now(self)
    }

    fn phase(&self, since: Duration) -> Phase
    {
        Self::phase(self, since)
    }

    fn may_stay(&self) -> bool
    {
        true
    }

    fn pause(&self)
    {
        pause();
    }
}

/// Wait [`POLL`]; a sleep cut short only asks again sooner.
pub fn pause()
{
    std::thread::sleep(POLL);
}

/// Ask devmgr, and log the first of a run of questions it did not answer.
#[cfg(target_os = "seraph")]
fn ask_devmgr(phase_query: u64) -> Option<DevicePhase>
{
    use std::sync::atomic::{AtomicBool, Ordering};

    static SILENT: AtomicBool = AtomicBool::new(false);

    // SAFETY: the calling thread's registered IPC buffer.
    let answer = unsafe {
        ipc::query_device_phase(
            phase_query,
            std::os::seraph::current_ipc_buf(),
            crate::ANSWER_TIMEOUT_MS,
        )
    };
    let was_silent = SILENT.swap(answer.is_err(), Ordering::Relaxed);
    if let Err(e) = &answer
        && !was_silent
    {
        std::os::seraph::log!(
            warn: "devmgr did not say whether a sleep holds the disks, {e}"
        );
    }
    answer.ok()
}

/// The waits of one request on servers of files, which end its bound after it
/// began, a device phase in between not counted.
#[derive(Debug)]
pub struct Wait<'s>
{
    sleeps: &'s Sleeps,
    began: Cell<Duration>,
    bound: Duration,
}

impl<'s> Wait<'s>
{
    /// The wait of a request that began now and may last `bound`.
    #[must_use]
    pub fn start(sleeps: &'s Sleeps, bound: Duration) -> Self
    {
        Self {
            sleeps,
            began: Cell::new(sleeps.now()),
            bound,
        }
    }

    /// The time left; zero once the bound has passed.
    #[must_use]
    pub fn left(&self) -> Duration
    {
        self.bound
            .saturating_sub(self.sleeps.now().saturating_sub(self.began.get()))
    }

    /// Whether to make a request again that its bound ended: an open phase is
    /// waited out, and the bound then counts from its end.
    #[must_use]
    pub fn goes_on(&self) -> bool
    {
        self.counts_from(expired(self.sleeps, self.began.get(), self.bound))
    }

    /// Whether to make a request again that its server answered `Held`
    /// ([`held_off`]).
    #[must_use]
    pub fn held_off(&self) -> bool
    {
        self.counts_from(held_off(self.sleeps, self.began.get(), self.bound))
    }

    /// Count the bound from where `next` says; whether the request is made again.
    fn counts_from(&self, next: Next) -> bool
    {
        match next
        {
            Next::Again { began } =>
            {
                self.began.set(began);
                true
            }
            Next::GiveUp | Next::NoPlace => false,
        }
    }

    /// The outcome of `op`, whose calls on this thread end within the time left,
    /// made again after a failure that is `unread` and that a phase overlapped. So
    /// `op` may be carried out twice.
    ///
    /// # Errors
    /// `op`'s last.
    #[cfg(target_os = "seraph")]
    pub fn run<T, E>(
        &self,
        unread: impl Fn(&E) -> bool,
        mut op: impl FnMut() -> Result<T, E>,
    ) -> Result<T, E>
    {
        loop
        {
            let now = Instant::now();
            let until = now.checked_add(self.left()).unwrap_or(now);
            let outcome = std::os::seraph::with_call_deadline(until, &mut op);
            if !matches!(&outcome, Err(e) if unread(e)) || !self.goes_on()
            {
                return outcome;
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::vec::Vec;

    use super::*;

    // Defect caught: each waiting thread asking devmgr for itself, which spends
    // devmgr's workers on one client, or a thread left waiting for an answer that
    // another one took.
    #[test]
    fn threads_that_wait_together_share_one_question()
    {
        static ASKED: AtomicU32 = AtomicU32::new(0);
        let slow = |_| {
            ASKED.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(200));
            Some(DevicePhase::Open)
        };
        let sleeps = Sleeps::with(1, slow, Instant::now());
        std::thread::scope(|scope| {
            let waiting: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| sleeps.phase(Duration::ZERO)))
                .collect();
            for thread in waiting
            {
                assert_eq!(thread.join().unwrap(), Phase::Open);
            }
        });
        assert_eq!(ASKED.load(Ordering::Relaxed), 1);
    }

    // Defect caught: a server given up although a phase ended in its wait, its
    // bound counted from the request instead of the phase's end, or one with no
    // phase waited for again.
    #[test]
    fn a_wait_goes_on_from_the_end_of_a_phase_alone()
    {
        const BOUND: Duration = Duration::from_millis(400);
        let past = |ask| {
            let sleeps = Sleeps::with(1, ask, Instant::now());
            let wait = Wait::start(&sleeps, BOUND);
            std::thread::sleep(BOUND);
            assert_eq!(wait.left(), Duration::ZERO);
            (wait.goes_on(), wait.left())
        };
        let (again, left) = past(|_| Some(DevicePhase::Ended { ago_ms: 100 }));
        assert!(again);
        assert!(left > Duration::ZERO && left <= Duration::from_millis(300));
        assert_eq!(past(|_| Some(DevicePhase::Never)), (false, Duration::ZERO));
        assert_eq!(past(|_| None), (false, Duration::ZERO));
    }

    // Defect caught: a request its server answered `Held` given up at once when no
    // phase is open any more, or its bound counted afresh by each such answer.
    #[test]
    fn a_wait_held_off_keeps_what_remains_of_its_bound()
    {
        const BOUND: Duration = Duration::from_millis(400);
        let sleeps = Sleeps::with(1, |_| Some(DevicePhase::Never), Instant::now());
        let wait = Wait::start(&sleeps, BOUND);
        let mut again = 0;
        while wait.held_off()
        {
            again += 1;
            assert!(wait.left() <= BOUND.saturating_sub(POLL * again));
        }
        assert!((1..=4).contains(&again), "{again}");
        assert_eq!(wait.left(), Duration::ZERO);
    }
}
