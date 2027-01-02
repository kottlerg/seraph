// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/lib.rs

//! Host-testable request logic of the `VirtIO` block driver.
//!
//! The driver binary (`main.rs`, `io.rs`) owns the device, the virtqueue,
//! and the IPC loop, and decides its clients' requests with the shared server
//! side of the block contract (`blk_server`). This library holds what is the
//! device's or the driver's own: the geometry the device's configuration
//! gives ([`geometry`]) and the sector a block starts at ([`device_sector`]),
//! the requests it makes of the device ([`Request`], [`carry_out`]), the outcome a
//! request's status byte means ([`IoOutcome`]), the requests the
//! driver's own threads send its service loop ([`OWN_TABLE`]), the record of a
//! request's time ([`RequestTiming`]), from which the driver logs a request
//! slower than [`SLOW_REQUEST`] with the reading of where its time went
//! ([`SlowCause`]), the hold of a system sleep on the device ([`Hold`]), with
//! the control thread's side of it ([`Relay`]), and the binding of the device's
//! wired line, which the driver gives up for one ([`LineBinding`]).

mod line;
mod request;
mod sleep;

use core::fmt;
use core::time::Duration;

pub use line::{LineBinding, LineCalls};
pub use request::{
    Chain, Data, MAX_CHAIN, Request, VIRTIO_BLK_F_BLK_SIZE, VIRTIO_BLK_F_FLUSH, block_features,
    carry_out,
};
pub use sleep::{Hold, Relay, Relayed};

use blk_server::{Geometry, Outcome};
use ipc::badge::{Badge, Rights};
use ipc::blk_labels;
use ipc::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Bytes per `VirtIO` block sector: the unit of a request header's `sector`
/// field and of the `capacity` config field, whatever the device's logical
/// block size (`VirtIO` 1.2 §5.2.4, §5.2.6).
pub const VIRTIO_SECTOR_SIZE: u64 = 512;

/// Byte offset of the `blk_size` field in the device config (`VirtIO` 1.2
/// §5.2.4: after `capacity`, `size_max`, `seg_max`, and `geometry`).
pub const CONFIG_BLK_SIZE_OFFSET: u32 = 20;

/// Device status byte: request completed (`VIRTIO_BLK_S_OK`, `VirtIO` 1.2 §5.2.6).
pub const VIRTIO_BLK_S_OK: u8 = 0;
/// Device status byte: I/O error (`VIRTIO_BLK_S_IOERR`).
pub const VIRTIO_BLK_S_IOERR: u8 = 1;
/// Device status byte: request type unsupported (`VIRTIO_BLK_S_UNSUPP`).
pub const VIRTIO_BLK_S_UNSUPP: u8 = 2;

/// The geometry of a device reporting `capacity_sectors` 512-byte sectors, and,
/// when it offered [`VIRTIO_BLK_F_BLK_SIZE`] (`blk_size` is `Some`), that
/// logical block size. A device without the feature has 512-byte blocks.
///
/// Returns `None` for a reported block size the contract does not serve
/// ([`Geometry::new`]).
#[must_use]
pub fn geometry(capacity_sectors: u64, blk_size: Option<u32>) -> Option<Geometry>
{
    let block_size = blk_size.unwrap_or(512);
    // A size below one sector divides by 0, and is none the contract serves.
    Geometry::new(
        block_size,
        capacity_sectors.checked_div(sectors_per_block(block_size))?,
    )
}

/// The `VirtIO` sector the logical block `lba` of a device of `geometry` starts
/// at. Exact for every LBA below its capacity, which the driver checks before
/// converting; `None` for an LBA whose sector is past `u64`.
#[must_use]
pub fn device_sector(geometry: Geometry, lba: u64) -> Option<u64>
{
    lba.checked_mul(sectors_per_block(geometry.block_size))
}

/// 512-byte sectors per logical block of `block_size` bytes.
fn sectors_per_block(block_size: u32) -> u64
{
    u64::from(block_size) / VIRTIO_SECTOR_SIZE
}

/// Badge of the SEND on its own service endpoint through which the driver's
/// sweeper thread hands the service loop each sole-reference post, so every
/// change to the region table is made on the service loop's thread: a badge of the
/// driver's own kind (`blk_labels::DRIVER`), as [`DMA_BADGE`] is.
pub const SWEEPER_BADGE: u64 = Badge::with_identity_bits(blk_labels::DRIVER, Rights::NONE, 1).raw();

/// Badge of the SEND on its own service endpoint through which the thread that
/// calls devmgr reports each registration's result to the service loop.
pub const DMA_BADGE: u64 = Badge::with_identity_bits(blk_labels::DRIVER, Rights::NONE, 2).raw();

/// Badge of the SEND on its own service endpoint through which the control
/// thread passes devmgr's `SUSPEND` and `RESUME` to the service loop.
pub const POWER_BADGE: u64 = Badge::with_identity_bits(blk_labels::DRIVER, Rights::NONE, 3).raw();

/// Label of the sweeper thread's request to the service loop: `data[0]` the
/// correlator of a sole-reference post a sweep queue received, `data[1]` the
/// key of that queue ([`blk_server::SweepQueues`]). Served on the driver's own kind
/// alone ([`OWN_TABLE`]). Above every `blk_labels` label.
pub const SWEEP: u64 = 0x100;

/// Label of the devmgr thread's report to the service loop: `data[0]` the
/// correlator of a region devmgr was asked to map, `data[1]` and `data[2]` the
/// result ([`blk_server::Mapping::to_wire`]). The reply is `blk_errors::OUT_OF_BOUNDS` when the
/// region has ended meanwhile, so the thread ends it ([`blk_server::Report::Ended`]), and
/// `SUCCESS` otherwise. Served as [`SWEEP`] is.
pub const MAPPED: u64 = 0x101;

/// Label of the control thread's request to the service loop to take the device
/// down ([`Hold::suspend`]), with no data word. The reply is a
/// `driver_power_labels` code. Served as [`SWEEP`] is.
pub const SUSPEND: u64 = 0x102;

/// Label of the control thread's request to the service loop to set the device
/// up again ([`Hold::resume`]); as [`SUSPEND`] otherwise.
pub const RESUME: u64 = 0x103;

/// The operations of the driver's own threads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnOp
{
    /// [`SWEEP`].
    Sweep,
    /// [`MAPPED`].
    Mapped,
    /// [`SUSPEND`].
    Suspend,
    /// [`RESUME`].
    Resume,
}

/// The table the service loop checks a request from the driver's own threads
/// against, one whose badge is of the `blk_labels::DRIVER` kind; every other
/// request is `blk_labels::TABLE`'s.
pub const OWN_TABLE: Table<OwnOp, BadgeLayout> = Table::new(&[
    own_row(OwnOp::Sweep, SWEEP, 2),
    own_row(OwnOp::Mapped, MAPPED, 3),
    own_row(OwnOp::Suspend, SUSPEND, 0),
    own_row(OwnOp::Resume, RESUME, 0),
]);

/// A row of [`OWN_TABLE`]: `op` on the label `opcode`, with `words` data words.
const fn own_row(op: OwnOp, opcode: u64, words: u8) -> Row<OwnOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: blk_labels::DRIVER,
        rights: Need::Nothing,
        words: Count::exactly(words),
        caps: Count::exactly(0),
    }
}

const _: () = assert!(
    OWN_TABLE.serves_labels(&[SWEEP, MAPPED, SUSPEND, RESUME]),
    "a label of the driver's own threads has no row"
);

/// How a submitted block request ended, as the driver observed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoOutcome
{
    /// The device completed the request and wrote `status` into the
    /// status byte.
    Completed
    {
        /// The status byte the device wrote.
        status: u8,
    },
    /// The descriptor chain could not be queued; the device never saw the
    /// request.
    NotQueued,
    /// The device did not complete the request within the timeout, or
    /// published a completion the virtqueue refused or that names another
    /// chain. The request may still be in flight, so the device may still
    /// access the request's data buffer.
    Lost,
}

impl IoOutcome
{
    /// The outcome the request's client is answered with.
    ///
    /// A completion maps its status byte explicitly, `VIRTIO_BLK_S_OK`,
    /// `VIRTIO_BLK_S_IOERR` and `VIRTIO_BLK_S_UNSUPP`. A status byte outside the
    /// spec's set is [`Outcome::Failed`], as is a request without a completion;
    /// the raw byte is never forwarded, so it cannot alias another code.
    #[must_use]
    pub const fn outcome(self) -> Outcome
    {
        match self
        {
            IoOutcome::Completed {
                status: VIRTIO_BLK_S_OK,
            } => Outcome::Done,
            IoOutcome::Completed {
                status: VIRTIO_BLK_S_IOERR,
            } => Outcome::DeviceError,
            IoOutcome::Completed {
                status: VIRTIO_BLK_S_UNSUPP,
            } => Outcome::Unsupported,
            IoOutcome::Completed { .. } | IoOutcome::NotQueued | IoOutcome::Lost => Outcome::Failed,
        }
    }
}

/// A request that takes this long or longer, from its submission to the
/// device to its completion, or to the bound for a lost one, is logged with
/// where the time went ([`RequestTiming`]).
///
/// A fifth of vfsd's `FS_UNMOUNT_TIMEOUT_MS` (5 s,
/// `services/vfsd/src/main.rs`), the tightest bound a client puts on a call
/// that waits on a filesystem driver and so on this driver: a filesystem
/// request makes several block calls, so one block request this slow already
/// spends a fifth of that bound. A request takes milliseconds otherwise, so
/// the line is quiet unless a layer of the request path stalls. A diagnostic
/// bound that bounds no capacity: it decides only which requests are logged.
pub const SLOW_REQUEST: Duration = Duration::from_secs(1);

/// How long one completion wait lasts at most: the request path checks the
/// used ring at least this often while a request is in flight, whether or not
/// an interrupt signals it.
///
/// The checks are what tell a device that completes late from a completion
/// no interrupt signalled ([`SlowCause`]), and they find the second within
/// one check, which the slow-request line then names. Equal to
/// [`SLOW_REQUEST`], so a request that needs a check past its first wait is
/// one the line logs anyway, and a request the device completes in
/// milliseconds makes no check beyond the poll after its interrupt. A tuning
/// value that bounds no capacity: it decides how late a completion with no
/// interrupt is found, against one wake-up per second of a request in flight.
pub const COMPLETION_CHECK: Duration = Duration::from_secs(1);

/// How long, in milliseconds, the request path waits for the interrupt of a
/// completion a check found with no interrupt relayed, before it reads the
/// request as one no interrupt signalled ([`SlowCause::Interrupt`]).
///
/// The device publishes a completion before it signals it, so a check can
/// find a completion whose interrupt is microseconds away; the wait keeps
/// that race from reading as a lost interrupt. It runs only on a request a
/// check found, which has already waited [`COMPLETION_CHECK`]. A tuning value
/// that bounds no capacity.
pub const RELAY_GRACE_MS: u64 = 50;

/// A request still in flight this long after its submission is logged while
/// it lasts, once, at the first check at or past this time, so at most one
/// [`COMPLETION_CHECK`] later. A boot log so names a stalled request before a
/// client's bound ends a call waiting on it when more than this time and one
/// check is left of that bound at the request's submission. A client's bound
/// starts at its call, before the submission, and earlier block calls of the
/// same call spend part of it: vfsd's 10 s bound on a request's calls that
/// fall through to the root filesystem (`FALLTHROUGH_TIMEOUT_MS`,
/// `services/vfsd/src/deadline.rs`) leaves four seconds for them, the usual
/// case and not a guarantee.
///
/// Equal to vfsd's `FS_UNMOUNT_TIMEOUT_MS` (5 s), the tightest bound a client
/// puts on a call that waits on a filesystem driver and so on this driver.
/// That bound starts before the filesystem driver submits its request, so it
/// ends the call first and the line follows it. A diagnostic bound that bounds
/// no capacity: it decides only when the line is written.
pub const STALLED_REQUEST: Duration = Duration::from_secs(5);

/// What ended the last completion wait before the poll that found a
/// request's completion, or before the request's bound ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompletionWake
{
    /// No wait: the first poll after the submission found the completion.
    FirstPoll,
    /// The completion notification was signalled: the interrupt-service
    /// thread relayed an interrupt.
    Interrupt,
    /// The wait ran to its bound with no signal.
    WaitEnd,
    /// The wait failed on the cap path.
    WaitFailed,
}

impl fmt::Display for CompletionWake
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.write_str(match self
        {
            CompletionWake::FirstPoll => "first-poll",
            CompletionWake::Interrupt => "interrupt",
            CompletionWake::WaitEnd => "wait-end",
            CompletionWake::WaitFailed => "wait-failed",
        })
    }
}

/// Where a slow request's time went, read from its [`WaitTrace`]: the layer
/// between the submission and the request path's find of the completion that
/// held it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlowCause
{
    /// The device: the used ring held no completion at the last check before
    /// the one that found it, and the interrupt that signalled it reached the
    /// request path promptly; or no completion came within the bound.
    Device,
    /// The interrupt: a check found the completion with no interrupt relayed
    /// for it by the interrupt-service thread, even after
    /// [`RELAY_GRACE_MS`]. The interrupt did not reach the driver's
    /// interrupt-service thread, or that thread did not run; the request
    /// path's check recovered the completion.
    Interrupt,
    /// The request path's own wake: the interrupt was relayed for at least
    /// half the request's time before the request path found the completion,
    /// or the request path went unchecked, past its [`COMPLETION_CHECK`], for
    /// at least half of it.
    Wake,
}

impl fmt::Display for SlowCause
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.write_str(match self
        {
            SlowCause::Device => "device",
            SlowCause::Interrupt => "interrupt",
            SlowCause::Wake => "wake",
        })
    }
}

/// The completion waits and used-ring checks of one request, each time
/// measured from its submission: how many waits it made and what ended the
/// last of them, the last check that found the ring empty, the check that
/// found the completion, the interrupt relayed for it, and the longest
/// interval between two checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitTrace
{
    /// Completion waits made.
    pub waits: u32,
    /// What ended the last one ([`CompletionWake::FirstPoll`] before any).
    pub last: CompletionWake,
    /// The last check that found no completion.
    pub empty_at: Option<Duration>,
    /// The check that found the completion, `None` while none has.
    pub found_at: Option<Duration>,
    /// When the interrupt-service thread relayed the interrupt of the
    /// completion: a relay after the check before the one that found it, or in
    /// the grace after that one ([`RELAY_GRACE_MS`]).
    pub relay_at: Option<Duration>,
    /// The longest interval between two checks, the submission counting as
    /// the first.
    pub longest_gap: Duration,
    /// The latest check, from which the next one's interval is measured.
    last_check: Duration,
    /// The check before the one that found the completion: a relay before it
    /// signalled an earlier wake, not this completion.
    before_found: Duration,
}

impl Default for WaitTrace
{
    fn default() -> Self
    {
        Self {
            waits: 0,
            last: CompletionWake::FirstPoll,
            empty_at: None,
            found_at: None,
            relay_at: None,
            longest_gap: Duration::ZERO,
            last_check: Duration::ZERO,
            before_found: Duration::ZERO,
        }
    }
}

impl WaitTrace
{
    /// Record one completion wait's result as `SYS_NOTIFICATION_WAIT` with a
    /// timeout returns it: `Ok(0)` when the bound passed (a send carries at
    /// least one bit), `Ok(bits)` when the notification was signalled, `Err`
    /// when the wait failed.
    pub fn record(&mut self, result: Result<u64, i64>)
    {
        self.waits = self.waits.saturating_add(1);
        self.last = match result
        {
            Ok(0) => CompletionWake::WaitEnd,
            Ok(_) => CompletionWake::Interrupt,
            Err(_) => CompletionWake::WaitFailed,
        };
    }

    /// Record a check of the used ring at `at` that found no completion.
    pub fn empty(&mut self, at: Duration)
    {
        self.checked(at);
        self.empty_at = Some(at);
    }

    /// Record the check of the used ring at `at` that found the completion,
    /// and `relay`, the latest interrupt the interrupt-service thread
    /// relayed since the submission, read at the check. A relay counts for
    /// the completion only when it came after the check before this one: an
    /// earlier relay signalled a wake that found nothing.
    pub fn found(&mut self, at: Duration, relay: Option<Duration>)
    {
        let before = self.checked(at);
        self.found_at = Some(at);
        self.before_found = before;
        self.relay_at = relay.filter(|&r| r > before);
    }

    /// Note a check at `at` for the longest interval between checks, and
    /// return the check before it.
    fn checked(&mut self, at: Duration) -> Duration
    {
        let before = self.last_check;
        self.longest_gap = self.longest_gap.max(at.saturating_sub(before));
        self.last_check = at;
        before
    }

    /// Whether the completion was found by a check after a wait with no
    /// interrupt relayed for it, so the request path waits
    /// [`RELAY_GRACE_MS`] for one before the trace is read.
    #[must_use]
    pub fn awaits_relay(&self) -> bool
    {
        self.found_at.is_some() && self.relay_at.is_none() && self.waits > 0
    }

    /// Record `relay`, the latest relay read after the grace wait, when it
    /// came after the check before the one that found the completion.
    pub fn late_relay(&mut self, relay: Option<Duration>)
    {
        if self.relay_at.is_none()
        {
            self.relay_at = relay.filter(|&r| r > self.before_found);
        }
    }

    /// Where the request's time went (see [`SlowCause`]). The request's time
    /// is to the check that found the completion, or to the last check for a
    /// request no check found.
    #[must_use]
    pub fn cause(&self) -> SlowCause
    {
        let total = self.found_at.unwrap_or(self.last_check);
        let unchecked = self.longest_gap.saturating_sub(COMPLETION_CHECK);
        if !unchecked.is_zero() && unchecked.saturating_mul(2) >= total
        {
            return SlowCause::Wake;
        }
        match (self.found_at, self.relay_at)
        {
            (Some(_), None) if self.waits > 0 => SlowCause::Interrupt,
            (Some(found), Some(relay))
                if found.saturating_sub(relay).saturating_mul(2) >= found =>
            {
                SlowCause::Wake
            }
            _ => SlowCause::Device,
        }
    }
}

/// Where one request's time went: the device's work from the submission to
/// the completion (or to the bound, for a lost request), and the completion
/// waits and checks made in it. No transfer maps anything, so the device wait
/// is the whole of it; a lost request's device reset follows it and logs its
/// own line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestTiming
{
    /// From the submission to the poll that ended the request.
    pub device: Duration,
    /// The completion waits and checks made during `device`.
    pub waits: WaitTrace,
}

impl RequestTiming
{
    /// Whether the request is logged: it took [`SLOW_REQUEST`] or longer, or a
    /// check recovered its completion with no interrupt
    /// ([`SlowCause::Interrupt`]), which is logged whatever its time, so a
    /// lost interrupt is never recovered silently.
    #[must_use]
    pub fn is_slow(&self) -> bool
    {
        self.device >= SLOW_REQUEST || self.waits.cause() == SlowCause::Interrupt
    }
}

/// A time of a [`WaitTrace`] as a log value: milliseconds with the unit, or
/// `none`.
struct Millis(Option<Duration>);

impl fmt::Display for Millis
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self.0
        {
            Some(d) => write!(f, "{} ms", d.as_millis()),
            None => f.write_str("none"),
        }
    }
}

impl fmt::Display for RequestTiming
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        write!(
            f,
            "time={} ms completion={} waits={} cause={} empty_at={} relay_at={} max_gap={} ms",
            self.device.as_millis(),
            self.waits.last,
            self.waits.waits,
            self.waits.cause(),
            Millis(self.waits.empty_at),
            Millis(self.waits.relay_at),
            self.waits.longest_gap.as_millis(),
        )
    }
}

/// How long, in milliseconds, the next completion wait of a request lasts
/// once `elapsed` of its `timeout` has passed: what is left of the
/// timeout, rounded up, so the waits never end before the bound, and at most
/// `check` ([`COMPLETION_CHECK`]), so the used ring is checked that often.
/// Never 0, which waits with no bound, nor `u64::MAX`, which only tries once
/// (`SYS_NOTIFICATION_WAIT`'s sentinels). `None` once the bound has passed.
#[must_use]
pub fn completion_wait_ms(
    timeout: core::time::Duration,
    check: core::time::Duration,
    elapsed: core::time::Duration,
) -> Option<u64>
{
    let left = timeout.checked_sub(elapsed).filter(|d| !d.is_zero())?;
    let ms = left.min(check).as_nanos().div_ceil(1_000_000);
    Some(u64::try_from(ms).unwrap_or(u64::MAX).clamp(1, u64::MAX - 1))
}

#[cfg(test)]
mod tests
{
    use ipc::blk_errors;

    use super::*;
    #[test]
    fn a_wait_trace_names_what_ended_the_last_wait_and_counts_the_waits()
    {
        let mut trace = WaitTrace::default();
        assert_eq!(trace.last, CompletionWake::FirstPoll);
        trace.record(Ok(0));
        assert_eq!((trace.waits, trace.last), (1, CompletionWake::WaitEnd));
        trace.record(Ok(1));
        assert_eq!((trace.waits, trace.last), (2, CompletionWake::Interrupt));
        trace.record(Err(-3));
        assert_eq!((trace.waits, trace.last), (3, CompletionWake::WaitFailed));
    }

    #[test]
    fn a_request_is_slow_once_its_device_wait_reaches_the_bound()
    {
        use core::time::Duration;
        let timing = |device| RequestTiming {
            device,
            waits: WaitTrace::default(),
        };
        let just_under = SLOW_REQUEST
            .checked_sub(Duration::from_micros(1))
            .expect("SLOW_REQUEST is above 1 us");
        assert!(!timing(just_under).is_slow());
        assert!(timing(SLOW_REQUEST).is_slow());
    }

    // Defect caught: a slow-request line whose timing fields are not each
    // a `key=value` pair (docs/coding-standards.md § Log Messages), so a
    // search for `completion=interrupt` or `cause=device` finds no instance.
    #[test]
    fn a_request_timing_reads_as_key_value_pairs()
    {
        use core::time::Duration;
        let ms = Duration::from_millis;
        let mut waits = WaitTrace::default();
        waits.empty(Duration::ZERO);
        waits.record(Ok(1));
        waits.found(ms(1204), Some(ms(1203)));
        let timing = RequestTiming {
            device: ms(1204),
            waits,
        };
        assert_eq!(
            timing.to_string(),
            "time=1204 ms completion=interrupt waits=1 cause=device empty_at=0 ms \
             relay_at=1203 ms max_gap=1204 ms"
        );
        let timing = RequestTiming {
            device: ms(5),
            waits: WaitTrace::default(),
        };
        assert_eq!(
            timing.to_string(),
            "time=5 ms completion=first-poll waits=0 cause=device empty_at=none \
             relay_at=none max_gap=0 ms"
        );
    }

    /// A trace of a request checked every second from the submission, the
    /// ring empty at each check before `found`, which finds it after a wait
    /// that `last` ended, with `relay` the latest relay read at that check.
    fn trace(found: u64, last: Result<u64, i64>, relay: Option<u64>) -> WaitTrace
    {
        let ms = core::time::Duration::from_millis;
        let mut trace = WaitTrace::default();
        let mut at = 0;
        while at + 1000 < found
        {
            trace.empty(ms(at));
            trace.record(Ok(0));
            at += 1000;
        }
        trace.empty(ms(at));
        trace.record(last);
        trace.found(ms(found), relay.map(ms));
        trace
    }

    // The CI stall of #2068 read as a device that completes late: the ring
    // was empty at every check, and the interrupt woke the request path at
    // once.
    #[test]
    fn a_completion_signalled_at_once_after_empty_checks_is_the_devices()
    {
        let late = trace(35_279, Ok(1), Some(35_278));
        assert_eq!(late.cause(), SlowCause::Device);
        assert_eq!(late.empty_at, Some(core::time::Duration::from_secs(35)));
        // A request no check found within its bound is the device's too.
        let mut lost = WaitTrace::default();
        for s in 0..=50
        {
            lost.empty(core::time::Duration::from_secs(s));
            lost.record(Ok(0));
        }
        assert_eq!(lost.cause(), SlowCause::Device);
    }

    // Defect caught: a completion no interrupt signalled, found by the
    // request path's own check, logged as the device's, hiding the lost
    // interrupt the check recovered.
    #[test]
    fn a_completion_a_check_found_with_no_relay_is_the_interrupts()
    {
        let mut recovered = trace(2_000, Ok(0), None);
        assert!(recovered.awaits_relay());
        // The grace wait saw no relay either.
        recovered.late_relay(None);
        assert_eq!(recovered.cause(), SlowCause::Interrupt);
        assert_eq!(recovered.last, CompletionWake::WaitEnd);
        // Logged even when its wait ended early of the slow-request bound.
        let early = RequestTiming {
            device: core::time::Duration::from_millis(990),
            waits: recovered,
        };
        assert!(early.is_slow());
        let quick = RequestTiming {
            device: core::time::Duration::from_millis(990),
            waits: trace(990, Ok(1), Some(989)),
        };
        assert!(!quick.is_slow());
    }

    // A relay that lands in the grace after the check that found the
    // completion is the race of the check with the interrupt, not a lost one.
    #[test]
    fn a_relay_in_the_grace_wait_is_the_completions_own()
    {
        let mut raced = trace(2_000, Ok(0), None);
        raced.late_relay(Some(core::time::Duration::from_millis(2_001)));
        assert!(!raced.awaits_relay());
        assert_eq!(raced.cause(), SlowCause::Device);
        // A relay from before the check before the find signalled an earlier
        // wake, not this completion.
        let mut stale = trace(3_000, Ok(0), None);
        stale.late_relay(Some(core::time::Duration::from_millis(1_500)));
        assert_eq!(stale.cause(), SlowCause::Interrupt);
    }

    // An interrupt relayed long before the request path found the completion:
    // the request path's wake was late.
    #[test]
    fn a_relay_most_of_the_request_before_the_find_is_a_late_wake()
    {
        let ms = core::time::Duration::from_millis;
        let mut late_wake = WaitTrace::default();
        late_wake.empty(ms(0));
        late_wake.record(Ok(1));
        late_wake.found(ms(1_000), Some(ms(100)));
        assert_eq!(late_wake.cause(), SlowCause::Wake);
        // A relay in the second half of the request is the device's time.
        let mut device = WaitTrace::default();
        device.empty(ms(0));
        device.record(Ok(1));
        device.found(ms(1_000), Some(ms(600)));
        assert_eq!(device.cause(), SlowCause::Device);
    }

    // The request path not run: an interval between two checks far past the
    // check period, for most of the request.
    #[test]
    fn a_request_path_left_unchecked_for_most_of_the_request_is_a_late_wake()
    {
        let ms = core::time::Duration::from_millis;
        let mut unrun = WaitTrace::default();
        unrun.empty(ms(0));
        unrun.record(Ok(0));
        unrun.found(ms(35_000), Some(ms(34_999)));
        assert_eq!(unrun.longest_gap, ms(35_000));
        assert_eq!(unrun.cause(), SlowCause::Wake);
        // A gap of one check period is the request path running as it should.
        assert_eq!(trace(35_279, Ok(1), Some(35_278)).longest_gap, ms(1_000));
    }

    #[test]
    fn a_completion_wait_lasts_what_is_left_of_the_bound_at_most_one_check()
    {
        use core::time::Duration;
        let bound = Duration::from_secs(50);
        let check = COMPLETION_CHECK;
        assert_eq!(
            completion_wait_ms(bound, check, Duration::ZERO),
            Some(1_000)
        );
        assert_eq!(
            completion_wait_ms(bound, Duration::from_secs(60), Duration::ZERO),
            Some(50_000)
        );
        assert_eq!(
            completion_wait_ms(bound, check, Duration::from_millis(49_990)),
            Some(10)
        );
        // A partial millisecond rounds up, so the waits reach the bound.
        assert_eq!(
            completion_wait_ms(bound, check, Duration::from_micros(49_999_500)),
            Some(1)
        );
        assert_eq!(completion_wait_ms(bound, check, bound), None);
        assert_eq!(
            completion_wait_ms(bound, check, Duration::from_secs(60)),
            None
        );
    }

    #[test]
    fn geometry_without_the_feature_is_512_byte_blocks_over_the_sector_capacity()
    {
        let g = geometry(1000, None).expect("default block size");
        assert_eq!((g.block_size, g.capacity), (512, 1000));
        assert_eq!(device_sector(g, 7), Some(7));
    }

    #[test]
    fn geometry_of_a_4kn_device_counts_and_addresses_4096_byte_blocks()
    {
        // 1001 sectors hold 125 whole 4 KiB blocks; the partial tail block
        // is not addressable.
        let g = geometry(1001, Some(4096)).expect("4Kn");
        assert_eq!((g.block_size, g.capacity), (4096, 125));
        // LBA 1, where a GPT header sits, is VirtIO sector 8.
        assert_eq!(device_sector(g, 1), Some(8));
        // An LBA whose sector would wrap past u64 has none.
        assert_eq!(device_sector(g, u64::MAX / 8 + 1), None);
        assert_eq!(device_sector(g, u64::MAX / 8), Some(u64::MAX / 8 * 8));
    }

    #[test]
    fn reply_label_maps_spec_status_bytes_to_their_blk_errors()
    {
        let completed = |status| IoOutcome::Completed { status }.outcome().reply_label();
        assert_eq!(completed(VIRTIO_BLK_S_OK), blk_errors::SUCCESS);
        assert_eq!(
            completed(VIRTIO_BLK_S_IOERR),
            blk_errors::DEVICE_STATUS_IOERR
        );
        assert_eq!(
            completed(VIRTIO_BLK_S_UNSUPP),
            blk_errors::DEVICE_STATUS_UNSUPP
        );
    }

    #[test]
    fn reply_label_is_device_fault_for_every_other_outcome()
    {
        // 0xFF is the driver's not-completed sentinel, which is no
        // `blk_errors` code.
        for outcome in [
            IoOutcome::Completed { status: 0xFF },
            IoOutcome::Completed { status: 3 },
            IoOutcome::NotQueued,
            IoOutcome::Lost,
        ]
        {
            assert_eq!(outcome.outcome().reply_label(), blk_errors::DEVICE_FAULT);
        }
    }

    // Defect caught: a client's request served as the sweeper's, which would
    // end another client's region, or the sweeper's refused.
    #[test]
    fn the_drivers_own_labels_are_served_on_its_own_badges_alone()
    {
        use ipc::gate::Refusal;
        for (label, own, op, words) in [
            (SWEEP, SWEEPER_BADGE, OwnOp::Sweep, 2),
            (MAPPED, DMA_BADGE, OwnOp::Mapped, 3),
            (SUSPEND, POWER_BADGE, OwnOp::Suspend, 0),
            (RESUME, POWER_BADGE, OwnOp::Resume, 0),
        ]
        {
            let decide =
                |badge, words, caps| OWN_TABLE.admit(label, badge, words, caps).map(|a| a.op);
            assert_eq!(decide(own, words, 0), Ok(op));
            for badge in [
                0,
                ipc::devmgr_labels::driver_badge(blk_labels::MOUNT_AUTHORITY),
                blk_labels::partition_badge(2).unwrap(),
                blk_labels::region_badge(1).unwrap(),
            ]
            {
                assert_eq!(decide(badge, words, 0), Err(Refusal::WrongKind));
            }
            assert_eq!(decide(own, words + 1, 0), Err(Refusal::WordCount));
            assert_eq!(decide(own, words, 1), Err(Refusal::CapCount));
            assert_eq!(
                blk_labels::TABLE.admit(label, own, words, 0),
                Err(Refusal::UnknownLabel)
            );
            for client in blk_labels::LABELS
            {
                assert_eq!(
                    blk_labels::TABLE.admit(client, own, 2, 0).map(|a| a.op),
                    Err(Refusal::WrongKind)
                );
            }
        }
        assert_ne!(SWEEPER_BADGE, DMA_BADGE);
        assert!(![SWEEPER_BADGE, DMA_BADGE].contains(&POWER_BADGE));
    }
}
