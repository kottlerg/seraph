// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/memory_wait.rs

//! The memory wait: the state machine of a restart whose `CREATE_FROM_FILE`
//! procmgr refused for want of memory, which svcmgr's restart path
//! (`restart.rs`) and main loop drive
//! (`services/svcmgr/docs/restart-protocol.md` § Decision tree, the memory
//! wait).
//!
//! memmgr refuses a request from a budget node outside the system reserve
//! that would leave fewer free pages outside `promised` than the growth floor
//! (`services/memmgr/docs/memory-pool.md` § Allocation), and procmgr's create
//! of such a service then replies `OUT_OF_MEMORY`. Its pressure level reads
//! `CRITICAL` at or below that floor, and leaves it only once the free pool
//! clears the floor by a hysteresis band (§ Memory pressure), so a create
//! needing more than the margin above the floor is refused below `CRITICAL`
//! too, as is one needing a contiguous run memmgr cannot find. Only memory
//! coming free ends such a refusal. memmgr signals a change of level on the
//! Notification the std runtime registers for every process, but memory can
//! come free with no change of level, so svcmgr also retries on a timer, at
//! every level it has read: below `CRITICAL`, and at `CRITICAL` too, which the
//! level reads through the band above the growth floor, where memmgr admits a
//! create smaller than the margin above the floor. memmgr also signals an opening of
//! its draw room there, on a bit of its own, which svcmgr takes and leaves to
//! the timer ([`Wake::signal`]).
//!
//! The states of one service's restart, and the events that move it:
//!
//! - **Decided**: its death's restart was charged to the budget once
//!   (`should_restart`) and its create made. A refusal
//!   ([`MemoryWaits::on_refusal`] with [`Refused::Decided`]) moves it to
//!   *waiting* when the failure is `OUT_OF_MEMORY` and the service may wait,
//!   and *down* otherwise. The log sink ([`WaitPath::LogSink`]) waits on any
//!   failure: its permanent loss leaves the system with no log and, the sink
//!   being critical, shuts it down, so one refused create does not decide it.
//! - **Waiting** ([`MemoryWait`]; the entry is inactive and holds no instance,
//!   so no death post routes to it and no reader reports it running). svcmgr's
//!   level ([`MemoryWaits::record_level`]) decides the wake: unread, nothing
//!   retries it and the main loop waits with no timeout; read, a deadline
//!   [`MEMORY_RETRY_MS`] ahead, which no other event moves, retries it when
//!   it passes, whatever woke the main loop, and below `CRITICAL` a signal of
//!   a change of level retries it at once too ([`MemoryWaits::wake`],
//!   [`MemoryWaits::poll_timer`]). While the log sink waits the deadline runs
//!   whatever the level reads, and its timer's retries reach the log sink alone
//!   while the level is unread ([`Retry::applies_to`]).
//! - **Retry**: the create is made again, charging the budget nothing: the
//!   death it restarts was charged. Success leaves the wait: the service runs.
//!   A new instance that dies during its bootstrap is a new death, decided
//!   from the start and charged. A refusal ([`Refused::Retried`]) for want of
//!   memory moves it back to *waiting*, counting a timed retry made below
//!   `CRITICAL`, and to *down* once the counted retries reach
//!   [`MEMORY_RETRY_LIMIT`]; any other failure moves it to *down*. The log
//!   sink's refusals, for memory or not, move it back to *waiting*, counting
//!   every timed retry at every level, and to *down* once they reach
//!   [`LOG_SINK_RETRY_LIMIT`].
//! - **Down**: permanently down, as for any failure; its `critical` key
//!   decides the rest.

use ipc::memmgr_labels::PRESSURE_CRITICAL;

/// The interval, in milliseconds, at which svcmgr retries a restart that
/// waits for memory once it has read memmgr's level. A tuning value that
/// bounds no capacity: it is how late a create that would now succeed is
/// made, there being no event for memory coming free with no change of
/// level.
pub const MEMORY_RETRY_MS: u64 = 1000;

/// The timed retries of one memory wait after which the service is
/// permanently down: about a minute, at [`MEMORY_RETRY_MS`], of memory too
/// short for its create while the level reads below `CRITICAL`. A timed retry
/// made at `CRITICAL` is not counted, so an episode oomd has yet to end does
/// not count. A tuning value.
pub const MEMORY_RETRY_LIMIT: u32 = 60;

/// The timed retries of the log sink's wait after which it is permanently
/// down: about 10 s, at [`MEMORY_RETRY_MS`], counted at every level,
/// `CRITICAL` included. While the log sink waits no process's line is
/// retained, so its wait is bounded in time whatever ends the episode; the
/// bound covers a memory episode oomd ends (its grace, 2 s in the shipped and
/// test recipes) and crashd's report of the death (its `FAULT_BOUND`, 2 s).
/// A tuning value.
pub const LOG_SINK_RETRY_LIMIT: u32 = 10;

/// What a restart the log sink's wait made reports of the wait: its timed
/// retries, and the failure of the create that put the restart in it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Waited
{
    /// The wait's timed retries.
    pub timed_retries: u32,
    /// The failure of the create that put the restart in the wait.
    pub first_failure: CreateFailure,
}

/// svcmgr's line, among the log sink's held lines, for a restart the log
/// sink's wait made: `restart of <service> waited <n> timed retries,
/// first_failure=<failure>`, `<n>` the wait's timed retries and `<failure>`
/// [`CreateFailure::word`] of the create that put the restart in the wait
/// (`services/svcmgr/docs/restart-protocol.md` § Decision tree). svcmgr
/// writes the line through this type and svctest's `logd_reserve` phase reads
/// it back with [`read_waited`], so a reworded line cannot leave that phase
/// matching nothing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct WaitedLine<'a>
{
    /// The service's name.
    pub service: &'a str,
    /// What the line reports of the wait.
    pub waited: Waited,
}

/// The text of a [`WaitedLine`] before the service's name.
const WAITED_START: &str = "restart of ";
/// The text of a [`WaitedLine`] between the service's name and the count.
const WAITED_MID: &str = " waited ";
/// The text of a [`WaitedLine`] between the count and the failure.
const WAITED_END: &str = " timed retries, first_failure=";

impl core::fmt::Display for WaitedLine<'_>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        write!(
            f,
            "{WAITED_START}{}{WAITED_MID}{}{WAITED_END}{}",
            self.service,
            self.waited.timed_retries,
            self.waited.first_failure.word()
        )
    }
}

/// What the first [`WaitedLine`] for `service` that `text` holds reports,
/// wherever in `text` it starts; `None` when it holds none.
#[must_use]
pub fn read_waited(text: &[u8], service: &[u8]) -> Option<Waited>
{
    let start = WAITED_START.as_bytes();
    let mut rest = text;
    while let Some(at) = rest.windows(start.len()).position(|w| w == start)
    {
        rest = rest
            .get(at.saturating_add(start.len())..)
            .unwrap_or_default();
        let count = rest
            .strip_prefix(service)
            .and_then(|tail| tail.strip_prefix(WAITED_MID.as_bytes()));
        if let Some(waited) = count.and_then(count_then_end)
        {
            return Some(waited);
        }
    }
    None
}

/// The decimal count at the start of `text` and the failure after it, when
/// [`WAITED_END`] joins them.
fn count_then_end(text: &[u8]) -> Option<Waited>
{
    let digits = text.iter().take_while(|b| b.is_ascii_digit()).count();
    let (count, tail) = text.split_at_checked(digits)?;
    let first_failure = CreateFailure::read(tail.strip_prefix(WAITED_END.as_bytes())?)?;
    if count.is_empty()
    {
        return None;
    }
    let timed_retries = count.iter().try_fold(0u32, |n, &d| {
        n.checked_mul(10)?
            .checked_add(u32::from(d.checked_sub(b'0')?))
    })?;
    Some(Waited {
        timed_retries,
        first_failure,
    })
}

/// Why a restart's create failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CreateFailure
{
    /// procmgr replied `OUT_OF_MEMORY`.
    OutOfMemory,
    /// The binary was not read: the walk to it answered an I/O error, which
    /// vfsd's bound on a call that falls through to the root filesystem
    /// answers too, or procmgr replied `IO_ERROR` (`crate::launch_retry`).
    NotRead,
    /// Any other failure: a walk, a badge mint, a transport error, another
    /// procmgr refusal, a short reply, a step after the create.
    Other,
}

impl CreateFailure
{
    /// The failure's word in a [`WaitedLine`].
    #[must_use]
    pub const fn word(self) -> &'static str
    {
        match self
        {
            Self::OutOfMemory => "out-of-memory",
            Self::NotRead => "not-read",
            Self::Other => "other",
        }
    }

    /// The failure whose [`word`](Self::word) `text` starts with, when a
    /// space, a line's end or the text's end follows it.
    fn read(text: &[u8]) -> Option<Self>
    {
        [Self::OutOfMemory, Self::NotRead, Self::Other]
            .into_iter()
            .find(|failure| {
                text.strip_prefix(failure.word().as_bytes())
                    .is_some_and(|rest| matches!(rest.first(), None | Some(b' ' | b'\r' | b'\n')))
            })
    }
}

/// What woke svcmgr for its waiting restarts.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Wake
{
    /// A signal of the pressure Notification that carries the bit of a change
    /// of level ([`Wake::signal`]); svcmgr reads the level at it.
    Signal,
    /// The retry deadline has passed ([`MemoryWaits::poll_timer`] returned
    /// [`Timer::Due`]), whatever woke the main loop; an expiry of its wait
    /// alone is not this wake.
    Timer,
}

impl Wake
{
    /// The wake a take of the pressure Notification makes, `bits` being what
    /// the take returned and `level_bit` the bit memmgr sends on a change of
    /// level (`std::os::seraph::MEMORY_PRESSURE_BIT`): [`Wake::Signal`] when
    /// `bits` holds it, `None` otherwise. A take with only the bit of an
    /// opening of memmgr's draw room retries nothing: the hysteresis band
    /// spaces the changes of level, while nothing spaces the openings, so a
    /// draw room that a waiting create's partial grants close and its teardown
    /// reopens would retry the create at once, uncounted, at each opening.
    /// Memory come free with no change of level is the timer's.
    #[must_use]
    pub const fn signal(bits: u64, level_bit: u64) -> Option<Self>
    {
        if bits & level_bit != 0
        {
            Some(Self::Signal)
        }
        else
        {
            None
        }
    }
}

/// A retry of the waiting restarts that a [`Wake`] makes due
/// ([`Retry::applies_to`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Retry
{
    /// Whether the timer made it.
    pub timed: bool,
    /// Whether it counts against [`MEMORY_RETRY_LIMIT`]: a timed retry made
    /// while the level reads below `CRITICAL`. Signals are bounded by
    /// memmgr's changes of level, and time at `CRITICAL` is oomd's to end.
    /// The log sink's wait counts every timed retry ([`Retry::counts`]).
    pub counted: bool,
    /// Whether a level was read when it was made. A timed retry with the
    /// level unread, which the timer makes only while the log sink waits,
    /// retries the log sink alone.
    pub level_read: bool,
}

impl Retry
{
    /// Whether this retry makes the create of `wait` again: every retry for
    /// the log sink, and one made at a read level for any other service.
    #[must_use]
    pub const fn applies_to(&self, wait: &MemoryWait) -> bool
    {
        self.level_read || wait.log_sink
    }

    /// Whether a refusal of this retry of `wait` counts against its limit:
    /// every timed retry of the log sink's, and a counted one otherwise.
    #[must_use]
    pub const fn counts(&self, wait: &MemoryWait) -> bool
    {
        if wait.log_sink
        {
            self.timed
        }
        else
        {
            self.counted
        }
    }
}

/// Which waits a refused create of a service may enter
/// ([`MemoryWaits::on_refusal`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitPath
{
    /// A service outside the system reserve: it waits on `OUT_OF_MEMORY`
    /// while svcmgr has the pressure Notification.
    Ordinary,
    /// A service created in the system reserve (`reserve = yes`), not the log
    /// sink: it never waits, since its refusal means the reserve itself is
    /// spent.
    Reserve,
    /// The log sink (`log_sink = yes`): it waits on any failure, with or
    /// without the Notification, up to [`LOG_SINK_RETRY_LIMIT`] timed retries.
    /// Its death's lines stay held through the wait, until a next instance
    /// runs.
    LogSink,
}

/// Which restarts wait, as the retry timer reads them
/// ([`MemoryWaits::poll_timer`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Waiters
{
    /// No restart waits.
    None,
    /// Restarts wait, the log sink's not among them.
    Some,
    /// The log sink's restart waits, and perhaps others.
    LogSink,
}

/// The restart whose create procmgr refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused
{
    /// The restart of a death, just decided, with the death's exit reason.
    Decided
    {
        exit_reason: u64
    },
    /// A retry of a waiting restart.
    Retried
    {
        wait: MemoryWait, retry: Retry
    },
}

/// One waiting restart: the exit reason of the death it restarts, the
/// counted retries made of it so far, and whether it is the log sink's.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MemoryWait
{
    /// The exit reason of the death whose restart waits.
    pub exit_reason: u64,
    /// The counted retries the timer made, each refused ([`Retry::counts`]).
    pub timed_retries: u32,
    /// Whether it is the log sink's wait ([`WaitPath::LogSink`]).
    pub log_sink: bool,
    /// The instances that died during their bootstrap since the death, which
    /// the log sink's held lines count once a next instance runs (svcmgr's
    /// `restart.rs`); `0` for any other service's wait.
    pub bootstrap_deaths: u32,
    /// The exit reason of the last of those instances, or `exit_reason` when
    /// none died.
    pub last_exit_reason: u64,
    /// The failure of the create that put the restart in the wait.
    pub first_failure: CreateFailure,
}

impl MemoryWait
{
    /// Make this wait, of the log sink, the continuation of the death its
    /// held lines report: `routed_reason` the routed death's reason,
    /// `bootstrap_deaths` the instances that died during their bootstrap since,
    /// `last_exit_reason` the last one's, and `earlier` the report of the wait
    /// whose retry made the last of them, whose timed retries and first failure
    /// this wait carries on.
    pub const fn carry(
        &mut self,
        routed_reason: u64,
        bootstrap_deaths: u32,
        last_exit_reason: u64,
        earlier: Option<Waited>,
    )
    {
        self.exit_reason = routed_reason;
        self.bootstrap_deaths = bootstrap_deaths;
        self.last_exit_reason = last_exit_reason;
        if let Some(earlier) = earlier
        {
            self.timed_retries = earlier.timed_retries;
            self.first_failure = earlier.first_failure;
        }
    }

    /// This wait after `retry` of it was refused: a retry that counts
    /// ([`Retry::counts`]) adds one to its timed retries. The wait
    /// [`MemoryWaits::on_refusal`] ends down is reported so, its last retry
    /// counted.
    #[must_use]
    pub const fn retried(mut self, retry: Retry) -> Self
    {
        if retry.counts(&self)
        {
            self.timed_retries = self.timed_retries.saturating_add(1);
        }
        self
    }

    /// What a restart this wait made reports of it ([`WaitedLine`]).
    #[must_use]
    pub const fn waited(&self) -> Waited
    {
        Waited {
            timed_retries: self.timed_retries,
            first_failure: self.first_failure,
        }
    }
}

/// svcmgr's side of the memory wait: whether it has the pressure
/// Notification, memmgr's level as it last read it, and the retry timer's
/// deadline.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MemoryWaits
{
    registered: bool,
    level: Option<u64>,
    /// The deadline of the next timed retry on svcmgr's monotonic clock, in
    /// nanoseconds, while the timer runs.
    deadline_ns: Option<u64>,
}

/// Where the retry timer stands ([`MemoryWaits::poll_timer`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Timer
{
    /// No timer: the main loop waits with no timeout.
    Off,
    /// The main loop waits at most `ms` milliseconds.
    Wait
    {
        ms: u64
    },
    /// The deadline has passed: retry the waiting restarts as
    /// [`Wake::Timer`] now.
    Due,
}

/// Nanoseconds per millisecond.
const NS_PER_MS: u64 = 1_000_000;

/// [`MEMORY_RETRY_MS`] in nanoseconds.
const RETRY_NS: u64 = MEMORY_RETRY_MS * NS_PER_MS;

impl MemoryWaits
{
    /// `registered` is whether svcmgr waits on the pressure Notification;
    /// without it no service waits but the log sink ([`WaitPath::LogSink`]).
    /// The level starts unread.
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`registered` is whether svcmgr has the Notification a wait needs"
    )]
    pub const fn new(registered: bool) -> Self
    {
        Self {
            registered,
            level: None,
            deadline_ns: None,
        }
    }

    /// Record memmgr's level as svcmgr read it (`PRESSURE_*`), `None` when
    /// memmgr did not answer. svcmgr reads it after every refusal for want of
    /// memory and on every wake.
    pub fn record_level(&mut self, level: Option<u64>)
    {
        self.level = level;
    }

    /// Where the retry timer stands at `now_ns` (svcmgr's monotonic clock),
    /// which the main loop asks before every wait. While a restart waits
    /// (`waiting`) and a level has been read, `CRITICAL` included, or while
    /// the log sink's waits whatever the level, a deadline
    /// [`MEMORY_RETRY_MS`] ahead is armed once and kept: no event before it
    /// moves it, so a stream of requests cannot hold the timed retry off.
    /// [`Timer::Wait`] gives the time left to it, at least 1 ms;
    /// [`Timer::Due`] says it has passed and arms the next one. Otherwise the
    /// deadline is cleared and the timer is [`Timer::Off`]: the wait has no
    /// timeout, so svcmgr makes no idle wake-up.
    #[must_use]
    pub fn poll_timer(&mut self, waiting: Waiters, now_ns: u64) -> Timer
    {
        let armed = match waiting
        {
            Waiters::None => false,
            Waiters::Some => self.level.is_some(),
            Waiters::LogSink => true,
        };
        if !armed
        {
            self.deadline_ns = None;
            return Timer::Off;
        }
        let deadline = *self
            .deadline_ns
            .get_or_insert_with(|| now_ns.saturating_add(RETRY_NS));
        if now_ns >= deadline
        {
            self.deadline_ns = Some(now_ns.saturating_add(RETRY_NS));
            return Timer::Due;
        }
        Timer::Wait {
            ms: deadline.saturating_sub(now_ns).div_ceil(NS_PER_MS).max(1),
        }
    }

    /// The retry `wake` makes due, read against the level recorded on it. A
    /// signal retries only below `CRITICAL`, since one at `CRITICAL` is a rise
    /// to it, and none while the level is unread. The timer retries at every
    /// read level, since `CRITICAL` holds through the hysteresis band above the
    /// growth floor, where memmgr admits a create smaller than the margin
    /// (`services/memmgr/docs/memory-pool.md` § Allocation), and memmgr
    /// signals nothing while the free pool moves inside the band; its retry
    /// counts only below `CRITICAL`. A timer that fires with the level unread,
    /// which it does only while the log sink waits, retries the log sink alone
    /// ([`Retry::applies_to`]).
    #[must_use]
    pub fn wake(&self, wake: Wake) -> Option<Retry>
    {
        let below = self.below_critical();
        match wake
        {
            Wake::Signal => below.then_some(Retry {
                timed: false,
                counted: false,
                level_read: true,
            }),
            Wake::Timer => Some(Retry {
                timed: true,
                counted: below,
                level_read: self.level.is_some(),
            }),
        }
    }

    /// Where a refused create leaves the restart of a service on `path`:
    /// `Some` the wait it is in, `None` down ([`WaitPath`]). A reserve
    /// service never waits. Any other service waits on `OUT_OF_MEMORY` while
    /// svcmgr has the Notification, up to [`MEMORY_RETRY_LIMIT`] counted
    /// retries; the log sink waits on any failure, Notification or not, up to
    /// [`LOG_SINK_RETRY_LIMIT`].
    #[must_use]
    pub fn on_refusal(
        &self,
        refused: Refused,
        failure: CreateFailure,
        path: WaitPath,
    ) -> Option<MemoryWait>
    {
        let (log_sink, limit) = match path
        {
            WaitPath::Reserve => return None,
            WaitPath::Ordinary if failure != CreateFailure::OutOfMemory || !self.registered =>
            {
                return None;
            }
            WaitPath::Ordinary => (false, MEMORY_RETRY_LIMIT),
            WaitPath::LogSink => (true, LOG_SINK_RETRY_LIMIT),
        };
        match refused
        {
            Refused::Decided { exit_reason } => Some(MemoryWait {
                exit_reason,
                timed_retries: 0,
                log_sink,
                bootstrap_deaths: 0,
                last_exit_reason: exit_reason,
                first_failure: failure,
            }),
            Refused::Retried { wait, retry } =>
            {
                let wait = wait.retried(retry);
                (wait.timed_retries < limit).then_some(wait)
            }
        }
    }

    /// Whether the level last read is below `CRITICAL`.
    fn below_critical(&self) -> bool
    {
        matches!(self.level, Some(level) if level != PRESSURE_CRITICAL)
    }
}

#[cfg(test)]
mod tests
{
    use ipc::memmgr_labels::{PRESSURE_CRITICAL, PRESSURE_LOW, PRESSURE_NORMAL};

    use super::CreateFailure::{Other, OutOfMemory};
    use super::WaitPath::{LogSink, Ordinary, Reserve};
    use super::{
        LOG_SINK_RETRY_LIMIT, MEMORY_RETRY_LIMIT, MEMORY_RETRY_MS, MemoryWait, MemoryWaits,
        Refused, Retry, Timer, Waited, WaitedLine, Waiters, Wake, read_waited,
    };
    use crate::DeathTag;
    use crate::death_tag::routes;

    const KILLED: u64 = 0x2000;
    const LEVELS: [Option<u64>; 4] = [
        None,
        Some(PRESSURE_CRITICAL),
        Some(PRESSURE_LOW),
        Some(PRESSURE_NORMAL),
    ];
    const SIGNAL: Retry = Retry {
        timed: false,
        counted: false,
        level_read: true,
    };
    const TIMER: Retry = Retry {
        timed: true,
        counted: true,
        level_read: true,
    };
    const TIMER_AT_CRITICAL: Retry = Retry {
        timed: true,
        counted: false,
        level_read: true,
    };
    const TIMER_UNREAD: Retry = Retry {
        timed: true,
        counted: false,
        level_read: false,
    };

    fn at(level: Option<u64>) -> MemoryWaits
    {
        let mut waits = MemoryWaits::new(true);
        waits.record_level(level);
        waits
    }

    fn waiting() -> MemoryWait
    {
        MemoryWait {
            exit_reason: KILLED,
            timed_retries: 0,
            log_sink: false,
            bootstrap_deaths: 0,
            last_exit_reason: KILLED,
            first_failure: OutOfMemory,
        }
    }

    fn log_sink_waiting() -> MemoryWait
    {
        MemoryWait {
            log_sink: true,
            ..waiting()
        }
    }

    // Decided -> waiting at every level: at CRITICAL, as when oomd stops a
    // service that is not the one holding the memory, and below it, for a
    // create larger than the margin above the growth floor.
    #[test]
    fn a_refusal_for_memory_waits_at_every_level()
    {
        for level in LEVELS
        {
            assert_eq!(
                at(level).on_refusal(
                    Refused::Decided {
                        exit_reason: KILLED
                    },
                    OutOfMemory,
                    Ordinary
                ),
                Some(waiting())
            );
        }
    }

    // Decided -> down.
    #[test]
    fn a_reserve_service_and_every_other_failure_are_down()
    {
        for level in LEVELS
        {
            let refused = Refused::Decided {
                exit_reason: KILLED,
            };
            assert_eq!(at(level).on_refusal(refused, OutOfMemory, Reserve), None);
            assert_eq!(at(level).on_refusal(refused, Other, Ordinary), None);
        }
    }

    #[test]
    fn without_the_notification_no_restart_waits()
    {
        let waits = MemoryWaits::new(false);
        let refused = Refused::Decided {
            exit_reason: KILLED,
        };
        assert_eq!(waits.on_refusal(refused, OutOfMemory, Ordinary), None);
    }

    // Waiting: a signal retries only once the level it leaves reads below
    // CRITICAL; a signal of a rise to CRITICAL, or an unread level, retries
    // nothing.
    #[test]
    fn a_signal_retries_only_below_critical()
    {
        assert_eq!(at(None).wake(Wake::Signal), None);
        assert_eq!(at(Some(PRESSURE_CRITICAL)).wake(Wake::Signal), None);
        assert_eq!(at(Some(PRESSURE_LOW)).wake(Wake::Signal), Some(SIGNAL));
        assert_eq!(at(Some(PRESSURE_NORMAL)).wake(Wake::Signal), Some(SIGNAL));
    }

    // Waiting: only a take carrying the level's bit is a signal; one with only
    // another bit (an opening of memmgr's draw room) is left to the timer, so
    // the retries a signal makes uncounted stay bounded by the changes of
    // level.
    #[test]
    fn only_the_level_bit_is_a_signal()
    {
        const LEVEL: u64 = 1;
        const DRAW_ROOM: u64 = 2;
        assert_eq!(Wake::signal(LEVEL, LEVEL), Some(Wake::Signal));
        assert_eq!(Wake::signal(LEVEL | DRAW_ROOM, LEVEL), Some(Wake::Signal));
        assert_eq!(Wake::signal(DRAW_ROOM, LEVEL), None);
        assert_eq!(Wake::signal(0, LEVEL), None);
    }

    // The defect caught: a restart that waits at CRITICAL inside the
    // hysteresis band, where memmgr admits a create smaller than the margin
    // above the growth floor and signals nothing as the pool moves, never
    // retried. A tick retries at every read level, counted only below
    // CRITICAL; at an unread level it reaches the log sink alone.
    #[test]
    fn a_timer_tick_retries_at_every_read_level_counted_below_critical()
    {
        assert_eq!(at(None).wake(Wake::Timer), Some(TIMER_UNREAD));
        assert!(!TIMER_UNREAD.applies_to(&waiting()));
        assert!(TIMER_UNREAD.applies_to(&log_sink_waiting()));
        assert_eq!(
            at(Some(PRESSURE_CRITICAL)).wake(Wake::Timer),
            Some(TIMER_AT_CRITICAL)
        );
        assert_eq!(at(Some(PRESSURE_LOW)).wake(Wake::Timer), Some(TIMER));
        assert_eq!(at(Some(PRESSURE_NORMAL)).wake(Wake::Timer), Some(TIMER));
    }

    // No idle wake-up: the timer runs only while a restart waits and a level
    // has been read; at CRITICAL too, since memory can come free inside the
    // band with no change of level.
    #[test]
    fn the_timer_is_armed_only_while_a_restart_waits_at_a_read_level()
    {
        for level in LEVELS
        {
            assert_eq!(at(level).poll_timer(Waiters::None, 0), Timer::Off);
        }
        assert_eq!(at(None).poll_timer(Waiters::Some, 0), Timer::Off);
        let full = Timer::Wait {
            ms: MEMORY_RETRY_MS,
        };
        assert_eq!(
            at(Some(PRESSURE_CRITICAL)).poll_timer(Waiters::Some, 0),
            full
        );
        assert_eq!(at(Some(PRESSURE_LOW)).poll_timer(Waiters::Some, 0), full);
        assert_eq!(at(Some(PRESSURE_NORMAL)).poll_timer(Waiters::Some, 0), full);
    }

    // A timed retry at CRITICAL refused for want of memory waits again,
    // uncounted, however many there are: an oomd episode spends no budget.
    #[test]
    fn a_timed_retry_at_critical_is_not_counted()
    {
        let waits = at(Some(PRESSURE_CRITICAL));
        let mut wait = waiting();
        for _ in 0..(2 * MEMORY_RETRY_LIMIT)
        {
            wait = waits
                .on_refusal(
                    Refused::Retried {
                        wait,
                        retry: TIMER_AT_CRITICAL,
                    },
                    OutOfMemory,
                    Ordinary,
                )
                .expect("a retry at CRITICAL is not counted");
        }
        assert_eq!(wait, waiting());
    }

    // The deadline is armed once and kept: events that wake the main loop
    // before it (a request on svcmgr's endpoint, a death) only shorten the
    // next wait, so no stream of them holds the timed retry off. Once due it
    // is re-armed a full interval ahead.
    #[test]
    fn events_before_the_deadline_do_not_push_it_back()
    {
        let ms = 1_000_000;
        let mut waits = at(Some(PRESSURE_LOW));
        assert_eq!(waits.poll_timer(Waiters::Some, 0), Timer::Wait { ms: 1000 });
        for t in (100..1000).step_by(100)
        {
            assert_eq!(
                waits.poll_timer(Waiters::Some, t * ms),
                Timer::Wait { ms: 1000 - t }
            );
        }
        assert_eq!(
            waits.poll_timer(Waiters::Some, 999 * ms + 1),
            Timer::Wait { ms: 1 }
        );
        assert_eq!(waits.poll_timer(Waiters::Some, 1000 * ms), Timer::Due);
        assert_eq!(
            waits.poll_timer(Waiters::Some, 1200 * ms),
            Timer::Wait { ms: 800 }
        );
        // A loop that came back late finds it due at once.
        assert_eq!(waits.poll_timer(Waiters::Some, 5000 * ms), Timer::Due);
        assert_eq!(
            waits.poll_timer(Waiters::Some, 5000 * ms),
            Timer::Wait { ms: 1000 }
        );
    }

    // A level memmgr did not answer clears the deadline, and a read level
    // arms a fresh one; so does the end of every wait. A change between read
    // levels keeps it.
    #[test]
    fn an_unread_level_or_the_end_of_the_waits_clears_the_deadline()
    {
        let ms = 1_000_000;
        let mut waits = at(Some(PRESSURE_LOW));
        assert_eq!(waits.poll_timer(Waiters::Some, 0), Timer::Wait { ms: 1000 });
        waits.record_level(Some(PRESSURE_CRITICAL));
        assert_eq!(
            waits.poll_timer(Waiters::Some, 300 * ms),
            Timer::Wait { ms: 700 }
        );
        waits.record_level(None);
        assert_eq!(waits.poll_timer(Waiters::Some, 500 * ms), Timer::Off);
        waits.record_level(Some(PRESSURE_LOW));
        assert_eq!(
            waits.poll_timer(Waiters::Some, 700 * ms),
            Timer::Wait { ms: 1000 }
        );
        assert_eq!(waits.poll_timer(Waiters::None, 800 * ms), Timer::Off);
        assert_eq!(
            waits.poll_timer(Waiters::Some, 900 * ms),
            Timer::Wait { ms: 1000 }
        );
    }

    // Retry -> waiting: a retry on a signal refused for want of memory waits
    // again, uncounted; a timed one counts.
    #[test]
    fn a_refused_retry_waits_again()
    {
        let waits = at(Some(PRESSURE_LOW));
        let after_signal = waits.on_refusal(
            Refused::Retried {
                wait: waiting(),
                retry: SIGNAL,
            },
            OutOfMemory,
            Ordinary,
        );
        assert_eq!(after_signal, Some(waiting()));
        let after_timer = waits.on_refusal(
            Refused::Retried {
                wait: waiting(),
                retry: TIMER,
            },
            OutOfMemory,
            Ordinary,
        );
        assert_eq!(
            after_timer,
            Some(MemoryWait {
                timed_retries: 1,
                ..waiting()
            })
        );
    }

    // Retry -> down: any other failure of a retry.
    #[test]
    fn a_retry_failing_otherwise_is_down()
    {
        let refused = Refused::Retried {
            wait: waiting(),
            retry: TIMER,
        };
        assert_eq!(
            at(Some(PRESSURE_LOW)).on_refusal(refused, Other, Ordinary),
            None
        );
    }

    // Retry -> down: the limit of timed retries ends a wait whose memory never
    // comes free, so a critical service still reaches the shutdown path;
    // signals alone never do.
    #[test]
    fn the_limit_of_timed_retries_ends_the_wait()
    {
        let waits = at(Some(PRESSURE_NORMAL));
        let mut wait = waiting();
        for _ in 0..1000
        {
            wait = waits
                .on_refusal(
                    Refused::Retried {
                        wait,
                        retry: SIGNAL,
                    },
                    OutOfMemory,
                    Ordinary,
                )
                .expect("a signal's retry is not counted");
        }
        for count in 1..MEMORY_RETRY_LIMIT
        {
            wait = waits
                .on_refusal(
                    Refused::Retried { wait, retry: TIMER },
                    OutOfMemory,
                    Ordinary,
                )
                .expect("below the limit");
            assert_eq!(wait.timed_retries, count);
        }
        assert_eq!(
            waits.on_refusal(
                Refused::Retried { wait, retry: TIMER },
                OutOfMemory,
                Ordinary
            ),
            None
        );
        assert_eq!(wait.exit_reason, KILLED);
    }

    // The defect caught (#1874): the log sink's first refused create, for
    // memory or not, took it permanently down, and the critical sink's loss
    // shut the system down on that one refusal. It now waits, at every level
    // and without the Notification too.
    #[test]
    fn the_log_sink_waits_on_any_refusal()
    {
        let refused = Refused::Decided {
            exit_reason: KILLED,
        };
        for level in LEVELS
        {
            for failure in [OutOfMemory, Other]
            {
                assert_eq!(
                    at(level).on_refusal(refused, failure, LogSink),
                    Some(MemoryWait {
                        first_failure: failure,
                        ..log_sink_waiting()
                    })
                );
            }
        }
        let unregistered = MemoryWaits::new(false);
        assert_eq!(
            unregistered.on_refusal(refused, Other, LogSink),
            Some(MemoryWait {
                first_failure: Other,
                ..log_sink_waiting()
            })
        );
    }

    // The log sink's wait counts every timed retry, at CRITICAL and at an
    // unread level too, and ends down at LOG_SINK_RETRY_LIMIT, so a system
    // with no log reaches its shutdown in a bounded time; a signal's retry is
    // not counted.
    #[test]
    fn the_log_sink_wait_ends_at_its_limit_at_every_level()
    {
        for (level, timer) in [
            (None, TIMER_UNREAD),
            (Some(PRESSURE_CRITICAL), TIMER_AT_CRITICAL),
            (Some(PRESSURE_NORMAL), TIMER),
        ]
        {
            let waits = at(level);
            let mut wait = log_sink_waiting();
            wait = waits
                .on_refusal(
                    Refused::Retried {
                        wait,
                        retry: SIGNAL,
                    },
                    OutOfMemory,
                    LogSink,
                )
                .expect("a signal's retry is not counted");
            assert_eq!(wait.timed_retries, 0);
            for count in 1..LOG_SINK_RETRY_LIMIT
            {
                wait = waits
                    .on_refusal(Refused::Retried { wait, retry: timer }, Other, LogSink)
                    .expect("below the limit");
                assert_eq!(wait.timed_retries, count);
            }
            assert_eq!(
                waits.on_refusal(Refused::Retried { wait, retry: timer }, Other, LogSink),
                None
            );
        }
    }

    // The defect caught (PR #1943's review): the log sink's give-up print
    // reported the wait as it stood before its last refused retry, one timed
    // retry short of the limit. The wait after that refusal counts it.
    #[test]
    fn the_wait_given_up_counts_its_last_retry()
    {
        let waits = at(Some(PRESSURE_NORMAL));
        let mut wait = log_sink_waiting();
        for _ in 1..LOG_SINK_RETRY_LIMIT
        {
            wait = waits
                .on_refusal(Refused::Retried { wait, retry: TIMER }, Other, LogSink)
                .expect("below the limit");
        }
        assert_eq!(
            waits.on_refusal(Refused::Retried { wait, retry: TIMER }, Other, LogSink),
            None
        );
        let given_up = wait.retried(TIMER).waited();
        assert_eq!(given_up.timed_retries, LOG_SINK_RETRY_LIMIT);
        assert_eq!(wait.retried(SIGNAL).timed_retries, LOG_SINK_RETRY_LIMIT - 1);
    }

    // The timer runs while the log sink waits, whatever the level reads, and
    // its retry with the level unread reaches the log sink alone.
    #[test]
    fn the_timer_runs_while_the_log_sink_waits_at_any_level()
    {
        let full = Timer::Wait {
            ms: MEMORY_RETRY_MS,
        };
        for level in LEVELS
        {
            assert_eq!(at(level).poll_timer(Waiters::LogSink, 0), full);
        }
        let mut unregistered = MemoryWaits::new(false);
        assert_eq!(unregistered.poll_timer(Waiters::LogSink, 0), full);
    }

    // Waiting: the entry is inactive with no instance, so a late death post
    // of its dead instance, or of any instance, is dropped; a new death can
    // come only from a retry's new instance, which reactivates the entry.
    // The same inactive entry is what the stop authority and the shutdown
    // path read as not running (svcmgr's `service_running`).
    #[test]
    fn no_death_routes_to_a_waiting_entry()
    {
        for instance in [0, 1, 7]
        {
            assert!(!routes(DeathTag { slot: 3, instance }, false, instance));
        }
    }
    #[test]
    fn a_waited_line_reads_back_its_count_and_failure()
    {
        for (first_failure, word) in [(OutOfMemory, "out-of-memory"), (Other, "other")]
        {
            for timed_retries in [0, 7, LOG_SINK_RETRY_LIMIT, u32::MAX]
            {
                let waited = Waited {
                    timed_retries,
                    first_failure,
                };
                let line = WaitedLine {
                    service: "logd",
                    waited,
                }
                .to_string();
                assert_eq!(
                    line,
                    format!(
                        "restart of logd waited {timed_retries} timed retries, first_failure={word}"
                    )
                );
                assert_eq!(read_waited(line.as_bytes(), b"logd"), Some(waited));
                let prefixed = format!("[svcmgr] warn: {line}\r\n[svcmgr] next");
                assert_eq!(read_waited(prefixed.as_bytes(), b"logd"), Some(waited));
            }
        }
    }

    // The log sink's wait keeps the failure of the create that entered it,
    // whatever its retries' failures, so its line names why it waited.
    #[test]
    fn the_log_sink_wait_keeps_its_first_failure()
    {
        let waits = at(None);
        let wait = waits
            .on_refusal(
                Refused::Decided {
                    exit_reason: KILLED,
                },
                Other,
                LogSink,
            )
            .expect("the log sink waits on any failure");
        assert_eq!(wait.first_failure, Other);
        let again = waits
            .on_refusal(
                Refused::Retried { wait, retry: TIMER },
                OutOfMemory,
                LogSink,
            )
            .expect("one timed retry is within the limit");
        assert_eq!(
            again.waited(),
            Waited {
                timed_retries: 1,
                first_failure: Other,
            }
        );
        // A wait entered after an instance the retry made died during its
        // bootstrap carries the earlier wait's report on.
        let mut next = waits
            .on_refusal(Refused::Decided { exit_reason: 0x5 }, OutOfMemory, LogSink)
            .expect("the log sink waits on any failure");
        next.carry(KILLED, 1, 0x5, Some(again.waited()));
        assert_eq!(
            next,
            MemoryWait {
                timed_retries: 1,
                bootstrap_deaths: 1,
                last_exit_reason: 0x5,
                first_failure: Other,
                ..log_sink_waiting()
            }
        );
    }

    #[test]
    fn no_other_line_reads_as_a_waited_line()
    {
        let lines: [&[u8]; 10] = [
            b"restart of logd given up: no memory after 10 timed retries",
            b"restart of logd waits for memory",
            b"restart of logdx waited 3 timed retries, first_failure=other",
            b"restart of memhog waited 3 timed retries, first_failure=other",
            b"restart of logd waited  timed retries, first_failure=other",
            b"restart of logd waited 3 retries, first_failure=other",
            b"restart of logd waited 4294967296 timed retries, first_failure=other",
            b"restart of logd waited 3 timed retries",
            b"restart of logd waited 3 timed retries, first_failure=",
            b"restart of logd waited 3 timed retries, first_failure=otherwise",
        ];
        for line in lines
        {
            assert_eq!(
                read_waited(line, b"logd"),
                None,
                "{}",
                String::from_utf8_lossy(line)
            );
        }
    }

    #[test]
    fn a_waited_line_after_a_near_miss_is_found()
    {
        let text =
            b"restart of logd waits; restart of logd waited 2 timed retries, first_failure=other";
        assert_eq!(
            read_waited(text, b"logd"),
            Some(Waited {
                timed_retries: 2,
                first_failure: Other,
            })
        );
    }
}
