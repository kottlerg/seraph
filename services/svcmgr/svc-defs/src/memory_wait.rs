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
//!   memory that the wait's entry admits for the service (for a reserve
//!   service, only a walk refused for memory; procmgr's `OUT_OF_MEMORY`
//!   or svcmgr's own headroom refused moves a reserve service to *down* at once) moves it back to *waiting*,
//!   counting a timed retry made below `CRITICAL`, and to *down* once the counted retries reach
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
/// retries, and the cause of the failed create that put the restart in it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Waited
{
    /// The wait's timed retries.
    pub timed_retries: u32,
    /// The cause of the failed create that put the restart in the wait.
    pub first_cause: CreateCause,
}

/// svcmgr's line, among the log sink's held lines, for a restart the log
/// sink's wait made: `restart of <service> waited <n> timed retries,
/// first_failure=<failure> <cause>`, `<n>` the wait's timed retries,
/// `<failure>` [`CreateFailure::word`] and `<cause>` the [`CreateCause`] of
/// the failed create that put the restart in the wait
/// (`services/svcmgr/docs/restart-protocol.md` § Decision tree). The cause
/// rides this line because svcmgr writes no line of the create's failure while
/// no log sink receives, and this line is written once one does. svcmgr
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
            "{WAITED_START}{}{WAITED_MID}{}{WAITED_END}{} {}",
            self.service,
            self.waited.timed_retries,
            self.waited.first_cause.failure().word(),
            self.waited.first_cause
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

/// The decimal count at the start of `text`, and the failure and its cause
/// after it, when [`WAITED_END`] joins them and the cause is one of the
/// failure's.
fn count_then_end(text: &[u8]) -> Option<Waited>
{
    let (timed_retries, tail) = read_decimal(text)?;
    let timed_retries = u32::try_from(timed_retries).ok()?;
    let (failure, tail) = CreateFailure::read(tail.strip_prefix(WAITED_END.as_bytes())?)?;
    let (first_cause, _) = CreateCause::read(tail.strip_prefix(b" ")?)?;
    (first_cause.failure() == failure).then_some(Waited {
        timed_retries,
        first_cause,
    })
}

/// The decimal number at the start of `text`, and the text after it; `None`
/// when `text` starts with no digit or the number overflows a `u64`.
fn read_decimal(text: &[u8]) -> Option<(u64, &[u8])>
{
    let digits = text.iter().take_while(|b| b.is_ascii_digit()).count();
    let (number, tail) = text.split_at_checked(digits)?;
    if number.is_empty()
    {
        return None;
    }
    let value = number.iter().try_fold(0u64, |n, &d| {
        n.checked_mul(10)?
            .checked_add(u64::from(d.checked_sub(b'0')?))
    })?;
    Some((value, tail))
}

/// Whether `text` is at the end of a word: its end, a space or a line's end.
fn word_ends(text: &[u8]) -> bool
{
    matches!(text.first(), None | Some(b' ' | b'\r' | b'\n'))
}

/// Why a restart's create failed: the class of a [`CreateCause`]
/// ([`CreateCause::failure`]), on which the restart path decides.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CreateFailure
{
    /// procmgr replied `OUT_OF_MEMORY`, the walk to the binary was
    /// refused for want of memory ([`WalkError::OutOfMemory`]), or memmgr
    /// refused svcmgr the memory for its `CSpace` headroom or the instance's
    /// end queue ([`CreateStep::Headroom`]).
    OutOfMemory,
    /// The binary was not read: the walk to it answered an I/O error, which
    /// vfsd's bound on a call that falls through to the root filesystem
    /// answers too, or was not answered in time, or procmgr replied
    /// `IO_ERROR` (`crate::launch_retry`).
    NotRead,
    /// procmgr had not torn the last instance down within
    /// [`crate::launch_retry::RELEASE_BOUND_MS`] ([`CreateStep::Release`]).
    NotReleased,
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
            Self::NotReleased => "not-released",
            Self::Other => "other",
        }
    }

    /// The failure whose [`word`](Self::word) `text` starts with, when a
    /// space, a line's end or the text's end follows it, and the text after
    /// the word.
    fn read(text: &[u8]) -> Option<(Self, &[u8])>
    {
        [
            Self::OutOfMemory,
            Self::NotRead,
            Self::NotReleased,
            Self::Other,
        ]
        .into_iter()
        .find_map(|failure| {
            let rest = text.strip_prefix(failure.word().as_bytes())?;
            word_ends(rest).then_some((failure, rest))
        })
    }

    /// Whether svcmgr makes the create again after a delay
    /// (`crate::launch_retry`): the file server or procmgr was slow, which
    /// a later create can outlive.
    #[must_use]
    pub const fn retried_later(self) -> bool
    {
        matches!(self, Self::NotRead | Self::NotReleased)
    }
}

/// How a create failed: the step that failed, how it failed, and the time
/// from the create's start to the failure. svcmgr makes one for every failed
/// create, decides on its class ([`CreateCause::failure`]), and keeps the one
/// that puts the log sink's restart in its wait for the line it writes once a
/// next instance runs ([`WaitedLine`]), since a line it wrote of the failure
/// meanwhile would reach no log sink. The time tells a bound that ran out (a
/// walk or a procmgr call on the binary's file server, 10 s each) from a
/// failure answered at once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CreateCause
{
    /// The step that failed, and how.
    pub step: CreateStep,
    /// Milliseconds from the create's start to the failure, saturated.
    pub elapsed_ms: u32,
}

/// The step of a create that failed, and how ([`CreateCause`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CreateStep
{
    /// procmgr had not posted the last instance's end within
    /// [`crate::launch_retry::RELEASE_BOUND_MS`], so what that instance held
    /// is not known to be back and none of the create's steps was made.
    Release,
    /// svcmgr's `CSpace` had no headroom for the create and memmgr refused
    /// the memory to grow it, or memmgr refused the memory of the queue the
    /// new instance's end is posted to, so none of the create's steps was
    /// made.
    Headroom,
    /// A step of svcmgr's own before the walk: the argv/env cap, the
    /// bootstrap badge's mint, svcmgr's root cap, the create's name, or the
    /// recipe's binary path.
    Prepare,
    /// The walk from svcmgr's root to the binary (`NS_LOOKUP`).
    Walk(WalkError),
    /// The `CREATE_FROM_FILE` call failed in transport, with this syscall
    /// error code.
    Call(i64),
    /// procmgr answered `CREATE_FROM_FILE` with this error label
    /// (`ipc::procmgr_errors`).
    Refused(u64),
    /// A step after procmgr's create: a success reply short of its caps, the
    /// new child's end queue, its namespace, its death observers, its start,
    /// or its bootstrap rounds.
    Start,
}

/// How the walk to a create's binary failed, as the std runtime's
/// `std::io::ErrorKind` reports it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WalkError
{
    /// A call of the walk was not answered in time (`TimedOut`).
    TimedOut,
    /// An I/O error (`Other`): vfsd's answer to a lookup whose fall-through
    /// call to the root filesystem has not returned within its bound
    /// (`FALLTHROUGH_TIMEOUT_MS`), a file server's to a read it failed, and
    /// the std runtime's for an error label it does not know.
    Io,
    /// The file server refused the walk for want of memory (`OutOfMemory`):
    /// the root filesystem's driver could not take the page a node of a path
    /// no live endpoint has reached needs. That page is charged outside the
    /// system reserve (services/fs/fat/docs/storage-layout.md § Components), so the refusal
    /// does not show the reserve spent.
    OutOfMemory,
    /// Any other error: a name not found, a permission denied, a server gone.
    Failed,
}

impl WalkError
{
    /// Whether the create that failed its walk with this error writes a line
    /// of its own for it: every error but [`WalkError::OutOfMemory`]. That one
    /// puts the restart in the memory wait, whose retries come once a second at
    /// `CRITICAL` with no limit, so its once-per-decision line (svcmgr's
    /// `restart.rs`) is its only report.
    #[must_use]
    pub const fn logged(self) -> bool
    {
        !matches!(self, Self::OutOfMemory)
    }

    /// Whether the walk says only that a file server was slow or failed a read,
    /// not that the file is absent or refused: another try may find it.
    #[must_use]
    pub const fn unread(self) -> bool
    {
        matches!(self, Self::TimedOut | Self::Io)
    }

    /// The error a walk that failed with `kind` is.
    #[must_use]
    pub fn of(kind: std::io::ErrorKind) -> Self
    {
        // `ErrorKind` is non-exhaustive, so every other kind is compared
        // rather than matched.
        if kind == std::io::ErrorKind::TimedOut
        {
            Self::TimedOut
        }
        else if kind == std::io::ErrorKind::Other
        {
            Self::Io
        }
        else if kind == std::io::ErrorKind::OutOfMemory
        {
            Self::OutOfMemory
        }
        else
        {
            Self::Failed
        }
    }

    /// The error's word in a [`CreateCause`]'s text.
    const fn word(self) -> &'static str
    {
        match self
        {
            Self::TimedOut => "timed-out",
            Self::Io => "io",
            Self::OutOfMemory => "out-of-memory",
            Self::Failed => "failed",
        }
    }
}

/// The text before a [`CreateCause`]'s step.
const STEP: &str = "step=";
/// The text before a failed walk's error.
const WALK_ERROR: &str = "walk error=";
/// The text before a failed call's syscall error code.
const CALL_ERROR: &str = "call error=";
/// The text before procmgr's error label.
const REFUSED_LABEL: &str = "create label=0x";
/// The teardown of the last instance.
const RELEASE: &str = "release";
/// The hold of svcmgr's `CSpace` headroom, and the end queue's memory.
const HEADROOM: &str = "headroom";
/// The step before the walk.
const PREPARE: &str = "prepare";
/// The step after the create.
const START: &str = "start";
/// The text before a [`CreateCause`]'s time.
const ELAPSED: &str = " elapsed_ms=";

impl CreateCause
{
    /// The cause of a create started at `started_ns` whose `step` failed at
    /// `now_ns`, both on one monotonic clock.
    #[must_use]
    pub fn since(step: CreateStep, started_ns: u64, now_ns: u64) -> Self
    {
        let elapsed_ms = now_ns.saturating_sub(started_ns) / 1_000_000;
        Self {
            step,
            elapsed_ms: u32::try_from(elapsed_ms).unwrap_or(u32::MAX),
        }
    }

    /// The class of the failure, on which the restart path decides:
    /// [`CreateFailure::OutOfMemory`] for procmgr's `OUT_OF_MEMORY`, a
    /// walk refused for want of memory and svcmgr's own headroom refused;
    /// [`CreateFailure::NotRead`] for a walk that answered an I/O error or
    /// was not answered in time, and for procmgr's `IO_ERROR`, its failed
    /// read of the file; [`CreateFailure::NotReleased`] for a last instance
    /// not torn down; [`CreateFailure::Other`] for every other.
    #[must_use]
    pub const fn failure(self) -> CreateFailure
    {
        match self.step
        {
            CreateStep::Refused(ipc::procmgr_errors::OUT_OF_MEMORY)
            | CreateStep::Walk(WalkError::OutOfMemory)
            | CreateStep::Headroom => CreateFailure::OutOfMemory,
            CreateStep::Walk(error) if error.unread() => CreateFailure::NotRead,
            CreateStep::Refused(ipc::procmgr_errors::IO_ERROR) => CreateFailure::NotRead,
            CreateStep::Release => CreateFailure::NotReleased,
            CreateStep::Prepare
            | CreateStep::Walk(_)
            | CreateStep::Call(_)
            | CreateStep::Refused(_)
            | CreateStep::Start => CreateFailure::Other,
        }
    }

    /// The cause whose text `text` starts with, and the text after it, when
    /// a space, a line's end or the text's end follows it.
    fn read(text: &[u8]) -> Option<(Self, &[u8])>
    {
        let text = text.strip_prefix(STEP.as_bytes())?;
        let (step, rest) = if let Some(rest) = text.strip_prefix(WALK_ERROR.as_bytes())
        {
            let error = [
                WalkError::TimedOut,
                WalkError::Io,
                WalkError::OutOfMemory,
                WalkError::Failed,
            ]
            .into_iter()
            .find(|error| {
                rest.strip_prefix(error.word().as_bytes())
                    .is_some_and(|rest| rest.starts_with(ELAPSED.as_bytes()))
            })?;
            let rest = rest.get(error.word().len()..)?;
            (CreateStep::Walk(error), rest)
        }
        else if let Some(rest) = text.strip_prefix(CALL_ERROR.as_bytes())
        {
            let (negative, rest) = match rest.strip_prefix(b"-")
            {
                Some(rest) => (true, rest),
                None => (false, rest),
            };
            let (magnitude, rest) = read_decimal(rest)?;
            let code = if negative
            {
                0i64.checked_sub_unsigned(magnitude)?
            }
            else
            {
                i64::try_from(magnitude).ok()?
            };
            (CreateStep::Call(code), rest)
        }
        else if let Some(rest) = text.strip_prefix(REFUSED_LABEL.as_bytes())
        {
            let digits = rest.iter().take_while(|b| b.is_ascii_hexdigit()).count();
            let (hex, rest) = rest.split_at_checked(digits)?;
            if hex.is_empty()
            {
                return None;
            }
            let label = hex.iter().try_fold(0u64, |n, &d| {
                let digit = char::from(d).to_digit(16)?;
                n.checked_mul(16)?.checked_add(u64::from(digit))
            })?;
            (CreateStep::Refused(label), rest)
        }
        else if let Some(rest) = text.strip_prefix(RELEASE.as_bytes())
        {
            (CreateStep::Release, rest)
        }
        else if let Some(rest) = text.strip_prefix(HEADROOM.as_bytes())
        {
            (CreateStep::Headroom, rest)
        }
        else if let Some(rest) = text.strip_prefix(PREPARE.as_bytes())
        {
            (CreateStep::Prepare, rest)
        }
        else
        {
            (CreateStep::Start, text.strip_prefix(START.as_bytes())?)
        };
        let (elapsed_ms, rest) = read_decimal(rest.strip_prefix(ELAPSED.as_bytes())?)?;
        let elapsed_ms = u32::try_from(elapsed_ms).ok()?;
        word_ends(rest).then_some((Self { step, elapsed_ms }, rest))
    }
}

impl core::fmt::Display for CreateCause
{
    /// `step=<step> elapsed_ms=<ms>`, `<step>` one of `walk error=<error>`
    /// (`timed-out`, `io`, `out-of-memory` or `failed`), `call error=<code>`,
    /// `create label=0x<label>`, `release`, `headroom`, `prepare` and
    /// `start`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        f.write_str(STEP)?;
        match self.step
        {
            CreateStep::Release => f.write_str(RELEASE)?,
            CreateStep::Headroom => f.write_str(HEADROOM)?,
            CreateStep::Prepare => f.write_str(PREPARE)?,
            CreateStep::Walk(error) => write!(f, "{WALK_ERROR}{}", error.word())?,
            CreateStep::Call(code) => write!(f, "{CALL_ERROR}{code}")?,
            CreateStep::Refused(label) => write!(f, "{REFUSED_LABEL}{label:x}")?,
            CreateStep::Start => f.write_str(START)?,
        }
        write!(f, "{ELAPSED}{}", self.elapsed_ms)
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
    /// A service outside the system reserve: it waits on
    /// [`CreateFailure::OutOfMemory`] while svcmgr has the pressure Notification.
    Ordinary,
    /// A service created in the system reserve (`reserve = yes`), not the log
    /// sink: procmgr's `OUT_OF_MEMORY` puts it down at once, since its
    /// account's refusal means the reserve itself is spent, and so does
    /// [`CreateStep::Headroom`], svcmgr's account being in the reserve; a walk refused for
    /// memory puts it in the wait as any service, since that refusal comes from
    /// the root filesystem's charge outside the reserve
    /// ([`WalkError::OutOfMemory`]).
    Reserve,
    /// The log sink (`log_sink = yes`): it waits on any failure, with or
    /// without the Notification, up to [`LOG_SINK_RETRY_LIMIT`] timed retries.
    /// Its death's lines stay held through the wait, until a next instance
    /// runs.
    LogSink,
}

/// Which restarts wait, as the retry timer reads them
/// ([`MemoryWaits::poll_timer`]), and the main loop before a line of its own
/// ([`Waiters::takes_line`]).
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

impl Waiters
{
    /// Whether the main loop writes a line of svcmgr's own that `pending`,
    /// which takes the report it answers `true` for, has for it. While the log
    /// sink waits no log sink receives and the line would be lost, so `pending`
    /// is not asked and keeps its report for the first call after the wait.
    #[must_use]
    pub fn takes_line(self, pending: impl FnOnce() -> bool) -> bool
    {
        self != Self::LogSink && pending()
    }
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
    /// The cause of the failed create that put the restart in the wait.
    pub first_cause: CreateCause,
}

impl MemoryWait
{
    /// Make this wait, of the log sink, the continuation of the death its
    /// held lines report: `routed_reason` the routed death's reason,
    /// `bootstrap_deaths` the instances that died during their bootstrap since,
    /// `last_exit_reason` the last one's, and `earlier` the report of the wait
    /// whose retry made the last of them, whose timed retries and first cause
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
            self.first_cause = earlier.first_cause;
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

    /// Whether `retry` of this wait, refused, is the counted retry that reaches
    /// its limit ([`MEMORY_RETRY_LIMIT`], or [`LOG_SINK_RETRY_LIMIT`] for the log
    /// sink's): what [`MemoryWaits::on_refusal`] ends a wait down for, besides
    /// a refusal no wait takes, such as a reserve service's create refused by
    /// procmgr's `OUT_OF_MEMORY` at any count.
    #[must_use]
    pub const fn reaches_limit(self, retry: Retry) -> bool
    {
        let limit = if self.log_sink
        {
            LOG_SINK_RETRY_LIMIT
        }
        else
        {
            MEMORY_RETRY_LIMIT
        };
        self.retried(retry).timed_retries >= limit
    }

    /// What a restart this wait made reports of it ([`WaitedLine`]).
    #[must_use]
    pub const fn waited(&self) -> Waited
    {
        Waited {
            timed_retries: self.timed_retries,
            first_cause: self.first_cause,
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

    /// Where a create refused with `cause` leaves the restart of a service on
    /// `path`: `Some` the wait it is in, `None` down ([`WaitPath`]). A reserve
    /// service waits only on a walk refused for memory; any other service on
    /// that, on procmgr's `OUT_OF_MEMORY` and on svcmgr's headroom refused;
    /// each while svcmgr has the Notification, up to [`MEMORY_RETRY_LIMIT`] counted retries. The log
    /// sink waits on any failure, Notification or not, up to
    /// [`LOG_SINK_RETRY_LIMIT`].
    #[must_use]
    pub fn on_refusal(
        &self,
        refused: Refused,
        cause: CreateCause,
        path: WaitPath,
    ) -> Option<MemoryWait>
    {
        let (log_sink, limit) = match path
        {
            WaitPath::Reserve
                if cause.step != CreateStep::Walk(WalkError::OutOfMemory) || !self.registered =>
            {
                return None;
            }
            WaitPath::Ordinary
                if cause.failure() != CreateFailure::OutOfMemory || !self.registered =>
            {
                return None;
            }
            WaitPath::Reserve | WaitPath::Ordinary => (false, MEMORY_RETRY_LIMIT),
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
                first_cause: cause,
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

    use super::WaitPath::{LogSink, Ordinary, Reserve};
    use super::{
        CreateCause, CreateFailure, CreateStep, LOG_SINK_RETRY_LIMIT, MEMORY_RETRY_LIMIT,
        MEMORY_RETRY_MS, MemoryWait, MemoryWaits, Refused, Retry, Timer, Waited, WaitedLine,
        Waiters, Wake, WalkError, read_waited,
    };
    use crate::DeathTag;
    use crate::death_tag::routes;

    const KILLED: u64 = 0x2000;
    /// A create procmgr refused for want of memory, 3 ms in.
    const OUT_OF_MEMORY: CreateCause = CreateCause {
        step: CreateStep::Refused(ipc::procmgr_errors::OUT_OF_MEMORY),
        elapsed_ms: 3,
    };
    /// A walk the root filesystem refused for want of memory, 2 ms in.
    const WALK_OUT_OF_MEMORY: CreateCause = CreateCause {
        step: CreateStep::Walk(WalkError::OutOfMemory),
        elapsed_ms: 2,
    };
    /// A create that failed before its walk.
    const OTHER: CreateCause = CreateCause {
        step: CreateStep::Prepare,
        elapsed_ms: 0,
    };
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
            first_cause: OUT_OF_MEMORY,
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
                    OUT_OF_MEMORY,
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
            assert_eq!(at(level).on_refusal(refused, OUT_OF_MEMORY, Reserve), None);
            assert_eq!(
                at(level).on_refusal(refused, cause(CreateStep::Headroom, 0), Reserve),
                None
            );
            assert_eq!(at(level).on_refusal(refused, OTHER, Ordinary), None);
            assert_eq!(at(level).on_refusal(refused, OTHER, Reserve), None);
        }
    }

    // Decided -> waiting, for a reserve service too: a walk refused for
    // memory is the root filesystem's charge outside the reserve refused, not
    // the reserve spent. Its retries count as an ordinary wait's, up to
    // MEMORY_RETRY_LIMIT, and without the Notification it is down.
    #[test]
    fn a_walk_refused_for_memory_waits_for_every_service()
    {
        let wait = MemoryWait {
            first_cause: WALK_OUT_OF_MEMORY,
            ..waiting()
        };
        for level in LEVELS
        {
            let refused = Refused::Decided {
                exit_reason: KILLED,
            };
            for path in [Reserve, Ordinary]
            {
                assert_eq!(
                    at(level).on_refusal(refused, WALK_OUT_OF_MEMORY, path),
                    Some(wait)
                );
            }
        }
        let below = at(Some(PRESSURE_LOW));
        let last = MemoryWait {
            timed_retries: MEMORY_RETRY_LIMIT - 1,
            ..wait
        };
        let retried = Refused::Retried {
            wait: last,
            retry: TIMER,
        };
        assert_eq!(below.on_refusal(retried, WALK_OUT_OF_MEMORY, Reserve), None);
        let refused = Refused::Decided {
            exit_reason: KILLED,
        };
        assert_eq!(
            MemoryWaits::new(false).on_refusal(refused, WALK_OUT_OF_MEMORY, Reserve),
            None
        );
    }

    // Defect caught: a reserve service's wait, its retry refused by procmgr's
    // OUT_OF_MEMORY, ends down at any count, and svcmgr reported it as given up
    // after MEMORY_RETRY_LIMIT timed retries; only the retry that reaches the
    // limit reports so.
    #[test]
    fn only_the_retry_at_the_limit_ends_a_wait_at_it()
    {
        let below = at(Some(PRESSURE_LOW));
        let wait = MemoryWait {
            first_cause: WALK_OUT_OF_MEMORY,
            ..waiting()
        };
        let first = Refused::Retried { wait, retry: TIMER };
        assert_eq!(below.on_refusal(first, OUT_OF_MEMORY, Reserve), None);
        assert!(!wait.reaches_limit(TIMER));
        let last = MemoryWait {
            timed_retries: MEMORY_RETRY_LIMIT - 1,
            ..wait
        };
        let at_limit = Refused::Retried {
            wait: last,
            retry: TIMER,
        };
        assert_eq!(below.on_refusal(at_limit, OUT_OF_MEMORY, Ordinary), None);
        assert!(last.reaches_limit(TIMER));
        assert!(!last.reaches_limit(TIMER_AT_CRITICAL));
    }

    // Defect caught: a walk refused for memory wrote its line on every timed
    // retry of the wait it puts the restart in, once a second at CRITICAL.
    #[test]
    fn a_walk_refused_for_memory_writes_no_line_of_its_own()
    {
        for (error, logged) in [
            (WalkError::TimedOut, true),
            (WalkError::Io, true),
            (WalkError::OutOfMemory, false),
            (WalkError::Failed, true),
        ]
        {
            assert_eq!(error.logged(), logged, "{error:?}");
        }
    }

    #[test]
    fn without_the_notification_no_restart_waits()
    {
        let waits = MemoryWaits::new(false);
        let refused = Refused::Decided {
            exit_reason: KILLED,
        };
        assert_eq!(waits.on_refusal(refused, OUT_OF_MEMORY, Ordinary), None);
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
                    OUT_OF_MEMORY,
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
            OUT_OF_MEMORY,
            Ordinary,
        );
        assert_eq!(after_signal, Some(waiting()));
        let after_timer = waits.on_refusal(
            Refused::Retried {
                wait: waiting(),
                retry: TIMER,
            },
            OUT_OF_MEMORY,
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
            at(Some(PRESSURE_LOW)).on_refusal(refused, OTHER, Ordinary),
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
                    OUT_OF_MEMORY,
                    Ordinary,
                )
                .expect("a signal's retry is not counted");
        }
        for count in 1..MEMORY_RETRY_LIMIT
        {
            wait = waits
                .on_refusal(
                    Refused::Retried { wait, retry: TIMER },
                    OUT_OF_MEMORY,
                    Ordinary,
                )
                .expect("below the limit");
            assert_eq!(wait.timed_retries, count);
        }
        assert_eq!(
            waits.on_refusal(
                Refused::Retried { wait, retry: TIMER },
                OUT_OF_MEMORY,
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
            for failure in [OUT_OF_MEMORY, OTHER]
            {
                assert_eq!(
                    at(level).on_refusal(refused, failure, LogSink),
                    Some(MemoryWait {
                        first_cause: failure,
                        ..log_sink_waiting()
                    })
                );
            }
        }
        let unregistered = MemoryWaits::new(false);
        assert_eq!(
            unregistered.on_refusal(refused, OTHER, LogSink),
            Some(MemoryWait {
                first_cause: OTHER,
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
                    OUT_OF_MEMORY,
                    LogSink,
                )
                .expect("a signal's retry is not counted");
            assert_eq!(wait.timed_retries, 0);
            for count in 1..LOG_SINK_RETRY_LIMIT
            {
                wait = waits
                    .on_refusal(Refused::Retried { wait, retry: timer }, OTHER, LogSink)
                    .expect("below the limit");
                assert_eq!(wait.timed_retries, count);
            }
            assert_eq!(
                waits.on_refusal(Refused::Retried { wait, retry: timer }, OTHER, LogSink),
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
                .on_refusal(Refused::Retried { wait, retry: TIMER }, OTHER, LogSink)
                .expect("below the limit");
        }
        assert_eq!(
            waits.on_refusal(Refused::Retried { wait, retry: TIMER }, OTHER, LogSink),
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

    // Defect caught: a report taken while the log sink waits, whose line no log
    // sink receives and which is not made again once one does.
    #[test]
    fn a_line_pending_while_the_log_sink_waits_is_written_once_after()
    {
        for after in [Waiters::None, Waiters::Some]
        {
            let mut report = true;
            let mut take = || core::mem::take(&mut report);
            assert!(!Waiters::LogSink.takes_line(&mut take));
            assert!(!Waiters::LogSink.takes_line(&mut take));
            assert!(after.takes_line(&mut take), "{after:?}");
            assert!(!after.takes_line(&mut take), "{after:?}");
        }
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
    const fn cause(step: CreateStep, elapsed_ms: u32) -> CreateCause
    {
        CreateCause { step, elapsed_ms }
    }

    // Each step a create can fail at, with its text on the waited line: the
    // line names the failure's class first, which the restart path decided
    // on, then the step, how it failed, and when.
    fn causes() -> [(CreateCause, &'static str); 14]
    {
        [
            (
                cause(CreateStep::Release, 500),
                "not-released step=release elapsed_ms=500",
            ),
            (
                WALK_OUT_OF_MEMORY,
                "out-of-memory step=walk error=out-of-memory elapsed_ms=2",
            ),
            (
                OUT_OF_MEMORY,
                "out-of-memory step=create label=0x2 elapsed_ms=3",
            ),
            (OTHER, "other step=prepare elapsed_ms=0"),
            (
                cause(CreateStep::Headroom, 4),
                "out-of-memory step=headroom elapsed_ms=4",
            ),
            (
                cause(CreateStep::Walk(WalkError::Io), 10_004),
                "not-read step=walk error=io elapsed_ms=10004",
            ),
            (
                cause(CreateStep::Walk(WalkError::TimedOut), 7),
                "not-read step=walk error=timed-out elapsed_ms=7",
            ),
            (
                cause(CreateStep::Walk(WalkError::Failed), 1),
                "other step=walk error=failed elapsed_ms=1",
            ),
            (
                cause(CreateStep::Refused(ipc::procmgr_errors::IO_ERROR), 10_020),
                "not-read step=create label=0xa elapsed_ms=10020",
            ),
            (
                cause(CreateStep::Refused(u64::MAX), u32::MAX),
                "other step=create label=0xffffffffffffffff elapsed_ms=4294967295",
            ),
            (
                cause(CreateStep::Call(-3), 2),
                "other step=call error=-3 elapsed_ms=2",
            ),
            (
                cause(CreateStep::Call(i64::MIN), 0),
                "other step=call error=-9223372036854775808 elapsed_ms=0",
            ),
            (
                cause(CreateStep::Call(i64::MAX), 0),
                "other step=call error=9223372036854775807 elapsed_ms=0",
            ),
            (
                cause(CreateStep::Start, 40),
                "other step=start elapsed_ms=40",
            ),
        ]
    }

    #[test]
    fn a_waited_line_reads_back_its_count_and_cause()
    {
        for (first_cause, text) in causes()
        {
            for timed_retries in [0, 7, LOG_SINK_RETRY_LIMIT, u32::MAX]
            {
                let waited = Waited {
                    timed_retries,
                    first_cause,
                };
                let line = WaitedLine {
                    service: "logd",
                    waited,
                }
                .to_string();
                assert_eq!(
                    line,
                    format!(
                        "restart of logd waited {timed_retries} timed retries, first_failure={text}"
                    )
                );
                assert_eq!(read_waited(line.as_bytes(), b"logd"), Some(waited));
                let prefixed = format!("[svcmgr] warn: {line}\r\n[svcmgr] next");
                assert_eq!(read_waited(prefixed.as_bytes(), b"logd"), Some(waited));
            }
        }
    }

    // The binary not read and the last instance not torn down are what a later
    // create can outlive; memory has a wait of its own, and nothing else ends.
    #[test]
    fn a_slow_file_server_or_teardown_is_retried_later()
    {
        assert!(CreateFailure::NotRead.retried_later());
        assert!(CreateFailure::NotReleased.retried_later());
        assert!(!CreateFailure::OutOfMemory.retried_later());
        assert!(!CreateFailure::Other.retried_later());
    }

    // A walk that answered an I/O error or was not answered in time, and
    // procmgr's IO_ERROR, are the binary not read; procmgr's OUT_OF_MEMORY and
    // svcmgr's own headroom refused are the want of memory; every other step and error is another failure.
    #[test]
    fn a_cause_is_of_the_class_the_restart_path_decides_on()
    {
        let classes = [
            (OUT_OF_MEMORY, CreateFailure::OutOfMemory),
            (WALK_OUT_OF_MEMORY, CreateFailure::OutOfMemory),
            (cause(CreateStep::Headroom, 0), CreateFailure::OutOfMemory),
            (cause(CreateStep::Release, 0), CreateFailure::NotReleased),
            (OTHER, CreateFailure::Other),
            (
                cause(CreateStep::Walk(WalkError::Io), 0),
                CreateFailure::NotRead,
            ),
            (
                cause(CreateStep::Walk(WalkError::TimedOut), 0),
                CreateFailure::NotRead,
            ),
            (
                cause(CreateStep::Walk(WalkError::Failed), 0),
                CreateFailure::Other,
            ),
            (
                cause(CreateStep::Refused(ipc::procmgr_errors::IO_ERROR), 0),
                CreateFailure::NotRead,
            ),
            (
                cause(
                    CreateStep::Refused(ipc::procmgr_errors::SIGNATURE_REFUSED),
                    0,
                ),
                CreateFailure::Other,
            ),
            (cause(CreateStep::Call(-1), 0), CreateFailure::Other),
            (cause(CreateStep::Start, 0), CreateFailure::Other),
        ];
        for (cause, failure) in classes
        {
            assert_eq!(cause.failure(), failure, "{cause}");
        }
        assert_eq!(WalkError::of(std::io::ErrorKind::Other), WalkError::Io);
        assert_eq!(
            WalkError::of(std::io::ErrorKind::TimedOut),
            WalkError::TimedOut
        );
        assert_eq!(
            WalkError::of(std::io::ErrorKind::OutOfMemory),
            WalkError::OutOfMemory
        );
        for kind in [
            std::io::ErrorKind::NotFound,
            std::io::ErrorKind::PermissionDenied,
            std::io::ErrorKind::BrokenPipe,
        ]
        {
            assert_eq!(WalkError::of(kind), WalkError::Failed);
        }
    }

    // The time is whole milliseconds from the create's start, saturated at
    // both ends: a clock read before the start gives 0, and a stall past
    // u32::MAX ms reads as that.
    #[test]
    fn a_cause_times_its_failure_in_whole_milliseconds()
    {
        let at = |started_ns, now_ns| CreateCause::since(CreateStep::Start, started_ns, now_ns);
        assert_eq!(at(5, 5).elapsed_ms, 0);
        assert_eq!(at(1_000, 10_004_999_999).elapsed_ms, 10_004);
        assert_eq!(at(10, 5).elapsed_ms, 0);
        assert_eq!(at(0, u64::MAX).elapsed_ms, u32::MAX);
    }

    // The log sink's wait keeps the cause of the create that entered it,
    // whatever its retries' causes, so its line names why it waited.
    #[test]
    fn the_log_sink_wait_keeps_its_first_cause()
    {
        let waits = at(None);
        let wait = waits
            .on_refusal(
                Refused::Decided {
                    exit_reason: KILLED,
                },
                OTHER,
                LogSink,
            )
            .expect("the log sink waits on any failure");
        assert_eq!(wait.first_cause, OTHER);
        let again = waits
            .on_refusal(
                Refused::Retried { wait, retry: TIMER },
                OUT_OF_MEMORY,
                LogSink,
            )
            .expect("one timed retry is within the limit");
        assert_eq!(
            again.waited(),
            Waited {
                timed_retries: 1,
                first_cause: OTHER,
            }
        );
        // A wait entered after an instance the retry made died during its
        // bootstrap carries the earlier wait's report on.
        let mut next = waits
            .on_refusal(
                Refused::Decided { exit_reason: 0x5 },
                OUT_OF_MEMORY,
                LogSink,
            )
            .expect("the log sink waits on any failure");
        next.carry(KILLED, 1, 0x5, Some(again.waited()));
        assert_eq!(
            next,
            MemoryWait {
                timed_retries: 1,
                bootstrap_deaths: 1,
                last_exit_reason: 0x5,
                first_cause: OTHER,
                ..log_sink_waiting()
            }
        );
    }

    #[test]
    fn no_other_line_reads_as_a_waited_line()
    {
        const START: &str = "restart of logd waited 3 timed retries, first_failure=";
        let lines = [
            "restart of logd given up: no memory after 10 timed retries",
            "restart of logd waits for memory",
            "restart of logdx waited 3 timed retries, first_failure=other step=prepare elapsed_ms=0",
            "restart of memhog waited 3 timed retries, first_failure=other step=prepare elapsed_ms=0",
            "restart of logd waited  timed retries, first_failure=other step=prepare elapsed_ms=0",
            "restart of logd waited 3 retries, first_failure=other step=prepare elapsed_ms=0",
            "restart of logd waited 4294967296 timed retries, first_failure=other step=prepare elapsed_ms=0",
            "restart of logd waited 3 timed retries",
        ];
        // A failure word, a cause, and the two agreeing, each required.
        let tails = [
            "",
            "other",
            "other ",
            "otherwise step=prepare elapsed_ms=0",
            "other step=prepare",
            "other step=prepare elapsed_ms=",
            "other step=prepare elapsed_ms=4294967296",
            "other step=prepare elapsed_ms=0x",
            "other step=preparing elapsed_ms=0",
            "other step=unknown elapsed_ms=0",
            "other step=walk error=iox elapsed_ms=0",
            "other step=walk error= elapsed_ms=0",
            "other step=create label=0x elapsed_ms=0",
            "other step=create label=0x10000000000000000 elapsed_ms=0",
            "other step=call error=- elapsed_ms=0",
            "other step=call error=9223372036854775808 elapsed_ms=0",
            "other step=call error=-9223372036854775809 elapsed_ms=0",
            "not-read step=prepare elapsed_ms=0",
            "other step=walk error=io elapsed_ms=0",
            "out-of-memory step=create label=0xa elapsed_ms=0",
            "not-read step=create label=0x2 elapsed_ms=0",
        ];
        let tails = tails.iter().map(|tail| format!("{START}{tail}"));
        for line in lines.iter().map(|line| (*line).to_owned()).chain(tails)
        {
            assert_eq!(read_waited(line.as_bytes(), b"logd"), None, "{line}");
        }
    }

    #[test]
    fn a_waited_line_after_a_near_miss_is_found()
    {
        let text = b"restart of logd waits; restart of logd waited 2 timed retries, \
                     first_failure=other step=prepare elapsed_ms=0";
        assert_eq!(
            read_waited(text, b"logd"),
            Some(Waited {
                timed_retries: 2,
                first_cause: OTHER,
            })
        );
    }
}
